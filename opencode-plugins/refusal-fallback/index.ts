// Refusal fallback plugin for OpenCode V2.
//
// When the assistant's final reply of an execution is a policy refusal, the
// session is transparently rerouted through a chain of "uncensored" models
// (from providers the user already configured). Once a fallback produces a
// normal answer, the session's model is restored to the original one.
//
// Detection happens on the latest assistant message of the session when the
// session is about to go idle (`experimental.idle` hook). The retry itself is
// driven by a synthetic message admitted inside that hook, so the session
// continues in the same execution with its existing context (including any
// text compaction summary).

import process from "node:process"
import {
  candidateCompactionCompatible,
  collectCompactionBindings,
  detectRefusal,
  formatModel,
  isVisionCapableCandidate,
  latestAssistant,
  modelKey,
  normalizeOptions,
  resolveOriginalModel,
  sameModel,
  sessionNeedsVision,
  startIndexFor,
  unwrapData,
  unwrapList,
} from "./detector.ts"
import { isProcessed, markProcessed, prunePending, sharedState } from "./runtime.mjs"

const LOG_PREFIX = "[refusal-fallback]"

function logInfo(...args) {
  console.log(LOG_PREFIX, ...args)
}
function logWarn(...args) {
  console.warn(LOG_PREFIX, ...args)
}
function logError(...args) {
  console.error(LOG_PREFIX, ...args)
}
function errorMessage(error) {
  return error instanceof Error ? error.message : String(error)
}

import { readFileSync, statSync } from "node:fs"
import { dirname, join } from "node:path"

const DEFAULT_ROUTER_STATE_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/router-state.json`
const DEFAULT_OPENCODE_COOLDOWNS_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/opencode-cooldowns.json`
const MAX_COOLDOWN_CACHE_ENTRIES = 8
const cooldownFileCaches = new Map()

function setCooldownFileCache(target, entry) {
  if (cooldownFileCaches.has(target)) cooldownFileCaches.delete(target)
  cooldownFileCaches.set(target, entry)
  while (cooldownFileCaches.size > MAX_COOLDOWN_CACHE_ENTRIES) {
    const oldest = cooldownFileCaches.keys().next().value
    if (oldest === undefined) break
    cooldownFileCaches.delete(oldest)
  }
}

function readCooldownFile(target) {
  if (!target) return { models: {}, providers: {} }
  const cached = cooldownFileCaches.get(target)
  try {
    const st = statSync(target)
    let raw = cached?.data
    if (!cached || st.mtimeMs !== cached.mtimeMs) {
      raw = JSON.parse(readFileSync(target, "utf8"))
      setCooldownFileCache(target, { mtimeMs: st.mtimeMs, data: raw })
    } else {
      setCooldownFileCache(target, cached)
    }
    if (!raw || typeof raw !== "object") return { models: {}, providers: {} }
    return {
      models: raw.model_cooldowns && typeof raw.model_cooldowns === "object" ? raw.model_cooldowns : {},
      providers: raw.provider_cooldowns && typeof raw.provider_cooldowns === "object" ? raw.provider_cooldowns : {},
    }
  } catch (err) {
    if (err?.code === "ENOENT") {
      cooldownFileCaches.delete(target)
      return { models: {}, providers: {} }
    }
    // Transient parse/I/O error: preserve last valid snapshot instead of blinding cooldown visibility.
    const raw = cached?.data
    if (raw && typeof raw === "object") {
      return {
        models: raw.model_cooldowns && typeof raw.model_cooldowns === "object" ? raw.model_cooldowns : {},
        providers: raw.provider_cooldowns && typeof raw.provider_cooldowns === "object" ? raw.provider_cooldowns : {},
      }
    }
    return { models: {}, providers: {} }
  }
}

function mergeCooldownMaps(a, b) {
  const out = {}
  for (const src of [a, b]) {
    if (!src || typeof src !== "object") continue
    for (const [k, entry] of Object.entries(src)) {
      if (!entry || typeof entry !== "object") continue
      const normKey = String(k).trim().toLowerCase()
      if (!normKey) continue
      const until = Number(entry.until || 0)
      if (!Number.isFinite(until)) continue
      const prev = out[normKey]
      if (!prev || until >= Number(prev.until || 0)) out[normKey] = entry
    }
  }
  return out
}

function readRouterCooldowns(routerStatePath, opencodeCooldownsPath) {
  const rsTarget = routerStatePath || DEFAULT_ROUTER_STATE_PATH
  const ocTarget =
    opencodeCooldownsPath ||
    (routerStatePath ? join(dirname(routerStatePath), "opencode-cooldowns.json") : DEFAULT_OPENCODE_COOLDOWNS_PATH)
  const rs = readCooldownFile(rsTarget)
  const oc = readCooldownFile(ocTarget)
  return {
    models: mergeCooldownMaps(rs.models, oc.models),
    providers: mergeCooldownMaps(rs.providers, oc.providers),
  }
}

function isCandidateInCooldown(candidate, cooldowns, nowSec) {
  const label = `${candidate.providerID}/${candidate.id}`.toLowerCase()
  const mc = cooldowns.models[label]
  if (mc && Number(mc.until || 0) > nowSec) return true
  const prov = String(candidate.providerID || "").toLowerCase()
  const pc = cooldowns.providers[prov]
  if (pc && Number(pc.until || 0) > nowSec) return true
  return false
}

function envDisabled() {
  const raw = String(process.env.REFUSAL_FALLBACK_DISABLED || "").toLowerCase()
  return raw === "1" || raw === "true"
}

function isHeadlessWorker() {
  const raw = String(process.env.OPENCODE_HEADLESS_WORKER || "").toLowerCase()
  return raw === "1" || raw === "true"
}

export function isForbiddenInfronRef(model) {
  const providerID = String(model?.providerID ?? model?.provider ?? model?.providerId ?? "").trim().toLowerCase()
  const id = String(model?.id ?? model?.modelID ?? model?.modelId ?? "").trim().toLowerCase()
  return providerID === "infron" && (!id.endsWith(":free") || id === "free" || id === ":free")
}

export function isOpenRouterPaidRef(model) {
  const providerID = String(model?.providerID ?? model?.provider ?? model?.providerId ?? "").trim().toLowerCase()
  const id = String(model?.id ?? model?.modelID ?? model?.modelId ?? "").trim().toLowerCase()
  return providerID === "openrouter_paid" || (providerID === "openrouter" && !id.endsWith(":free"))
}

export function sanitizeFallbackChain(rawChain) {
  const chain = Array.isArray(rawChain) ? rawChain : []
  const forbidden = chain.filter((m) => isForbiddenInfronRef(m))
  if (forbidden.length > 0) {
    logWarn("stripped forbidden Infron routes from fallback chain:", forbidden.map((m) => `${m?.providerID ?? m?.provider}/${m?.id}`).join(", "))
  }
  const cleaned = chain.filter((m) => !isForbiddenInfronRef(m))
  const free = cleaned.filter((m) => !isOpenRouterPaidRef(m))
  const paid = cleaned.filter((m) => isOpenRouterPaidRef(m))
  return free.concat(paid)
}

export default {
  id: "refusal-fallback",
  setup(ctx) {
    const state = sharedState()
    const options = normalizeOptions(ctx.options)
    state.debug = options.debug === true

    if (envDisabled()) {
      logInfo("disabled via REFUSAL_FALLBACK_DISABLED")
      return () => {}
    }
    if (isHeadlessWorker()) {
      logInfo("disabled in headless worker (OPENCODE_HEADLESS_WORKER)")
      return () => {}
    }
    if (!options.enabled) {
      logInfo("disabled via options.enabled=false")
      return () => {}
    }

    const chain = sanitizeFallbackChain(options.chain)
    const routerStatePath = typeof ctx.options?.routerStatePath === "string" && ctx.options.routerStatePath ? ctx.options.routerStatePath : DEFAULT_ROUTER_STATE_PATH
    const opencodeCooldownsPath =
      typeof ctx.options?.opencodeCooldownsPath === "string" && ctx.options.opencodeCooldownsPath
        ? ctx.options.opencodeCooldownsPath
        : typeof ctx.options?.routerStatePath === "string" && ctx.options.routerStatePath
          ? join(dirname(ctx.options.routerStatePath), "opencode-cooldowns.json")
          : DEFAULT_OPENCODE_COOLDOWNS_PATH
    logInfo("loaded", `chain=[${chain.map(formatModel).join(", ")}]`)
    if (chain.length === 0) {
      logInfo("empty chain; plugin will not reroute")
    }

    async function getSession(sessionID) {
      try {
        return unwrapData(await ctx.session.get({ sessionID }))
      } catch (error) {
        logError("session.get failed", sessionID, errorMessage(error))
        return undefined
      }
    }

    async function getContext(sessionID) {
      try {
        return unwrapList(await ctx.session.context({ sessionID }))
      } catch (error) {
        logError("session.context failed", sessionID, errorMessage(error))
        return []
      }
    }

    function toModelRef(model) {
      const ref = { providerID: model.providerID, id: model.id }
      if (model.variant) ref.variant = model.variant
      return ref
    }

    async function switchModel(sessionID, model) {
      await ctx.session.switchModel({ sessionID, model: toModelRef(model) })
    }

    // Restore the user's original model, unless the session was moved to an
    // unrelated model externally (never clobber a manual model change).
    // Returns true if restored (or intentionally skipped), false on transient failure.
    async function restoreOriginal(sessionID, pending, reason) {
      const original = pending?.originalModel
      if (!original) return true
      const current = await getSession(sessionID)
      if (!current) {
        logWarn("skip restore (session lookup failed)", sessionID, "original=", formatModel(original))
        return false
      }
      const currentModel = current?.model
      const currentKey = modelKey(currentModel)
      const originalKey = modelKey(original)

      if (currentKey && currentKey !== originalKey && pending.attempted instanceof Set && !pending.attempted.has(currentKey)) {
        logInfo("skip restore (model changed externally)", sessionID, formatModel(currentModel), "original=", formatModel(original))
        return true
      }
      if (currentKey === originalKey) return true
      try {
        await switchModel(sessionID, original)
        logInfo("restored model", sessionID, formatModel(original), `(was ${formatModel(currentModel)})`, reason || "")
        return true
      } catch (error) {
        logError("restore failed", sessionID, formatModel(original), errorMessage(error))
        return false
      }
    }

    // Try chain candidates from `startIndex`, preferring models NOT currently in
    // free-router cooldown (still falling back to cooled-down candidates if all
    // healthy candidates fail), handling compaction-portability checks, model
    // switches and the synthetic retry message.
    async function tryFallback({ sessionID, session, messages, pending, originalModel, startIndex, detection, messageID, attemptedOut, cooledOut }) {
      const bindings = collectCompactionBindings(messages)
      const cooldowns = readRouterCooldowns(routerStatePath, opencodeCooldownsPath)
      const nowSec = Date.now() / 1000
      const needsVision = sessionNeedsVision(session, messages)
      const orderedIndices = []
      const cooledIndices = []
      for (let i = startIndex; i < chain.length; i += 1) {
        if (isCandidateInCooldown(chain[i], cooldowns, nowSec)) cooledIndices.push(i)
        else orderedIndices.push(i)
      }
      let tryOrder = orderedIndices.concat(cooledIndices)
      if (needsVision) {
        const visionHealthy = orderedIndices.filter((i) => isVisionCapableCandidate(chain[i]))
        const visionCooled = cooledIndices.filter((i) => isVisionCapableCandidate(chain[i]))
        const textFallback = tryOrder.filter((i) => !isVisionCapableCandidate(chain[i]))
        tryOrder = visionHealthy.concat(visionCooled, textFallback)
      }
      const paidIdx = tryOrder.filter((i) => isOpenRouterPaidRef(chain[i]))
      const freeIdx = tryOrder.filter((i) => !isOpenRouterPaidRef(chain[i]))
      tryOrder = freeIdx.concat(paidIdx)
      let eligibleNonCooled = 0
      let eligibleCooled = 0
      const cooledSet = new Set(cooledIndices)

      for (const index of tryOrder) {
        const candidate = chain[index]
        const candidateKey = modelKey(candidate)

        if (pending) {
          if (candidateKey === modelKey(pending.originalModel) || pending.attempted?.has(candidateKey)) {
            continue
          }
        } else if (sameModel(candidate, originalModel)) {
          continue
        }

        const compatible = candidateCompactionCompatible(bindings, candidate)
        if (!compatible.ok) {
          logWarn("skip fallback candidate", sessionID, formatModel(candidate), `reason=${compatible.reason}`)
          continue
        }
        if (cooledSet.has(index)) eligibleCooled += 1
        else eligibleNonCooled += 1

        let switched = false
        try {
          await switchModel(sessionID, candidate)
          switched = true
          const attempt = pending ? (pending.steps || 0) + 1 : index + 1
          const synthetic = await ctx.session.synthetic({
            sessionID,
            text: options.instruction,
            metadata: {
              source: "refusal-fallback",
              attempt,
              original: modelKey(originalModel),
              fallback: candidateKey,
            },
          })
          const sentID = synthetic?.id ?? synthetic?.data?.id

          prunePending(state)
          if (pending) {
            pending.currentIndex = index
            pending.steps = attempt
            if (!(pending.attempted instanceof Set)) pending.attempted = new Set()
            pending.attempted.add(candidateKey)
            pending.sentMessageID = sentID
            pending.refusedMessageID = messageID
            state.pending.set(sessionID, pending)
          } else {
            state.pending.set(sessionID, {
              originalModel,
              currentIndex: index,
              attempted: new Set([modelKey(originalModel), candidateKey]),
              sentMessageID: sentID,
              refusedMessageID: messageID,
              createdAt: Date.now(),
              steps: 1,
            })
          }

          logInfo(
            "fallback",
            sessionID,
            `${formatModel(originalModel)} -> ${formatModel(candidate)}`,
            `attempt=${attempt}`,
            `msg=${messageID}`,
            detection.reason ? `reason=${detection.reason}` : "",
          )
          return true
        } catch (error) {
          logError("fallback switch/synthetic failed", sessionID, formatModel(candidate), errorMessage(error))
          if (switched) {
            if (attemptedOut instanceof Set) attemptedOut.add(candidateKey)
            if (pending) {
              if (!(pending.attempted instanceof Set)) pending.attempted = new Set()
              pending.attempted.add(candidateKey)
            }
          }
        }
      }
      if (cooledOut && eligibleCooled > 0 && eligibleNonCooled === 0) {
        cooledOut.allCooled = true
      }
      return false
    }

    async function handleIdle(event) {
      const sessionID = event?.sessionID
      if (typeof sessionID !== "string" || !sessionID) return

      // Wait for the session's own background work (shell, subagent, image).
      // The idle hook runs again when that work finishes; this also avoids
      // racing with Rune-managed background tasks.
      const background = Array.isArray(event?.background) ? event.background : []
      if (background.length > 0) return

      if (state.busy.has(sessionID)) return
      state.busy.add(sessionID)
      try {
        prunePending(state)
        const session = await getSession(sessionID)
        if (!session) return
        const messages = await getContext(sessionID)
        const { message: assistant } = latestAssistant(messages)
        if (!assistant) return
        const messageID = typeof assistant.id === "string" ? assistant.id : ""
        if (!messageID) return

        const detection = detectRefusal(assistant)
        const pending = state.pending.get(sessionID)

        // -----------------------------------------------------------------
        // Case A: nothing pending -> start the fallback chain on refusal.
        // -----------------------------------------------------------------
        if (!pending) {
          if (!detection.refused || isProcessed(state, messageID, sessionID)) return
          if (chain.length === 0) {
            markProcessed(state, messageID, 500, sessionID)
            return
          }
          const originalModel = resolveOriginalModel(undefined, session.model)
          if (!originalModel || !originalModel.providerID || !originalModel.id) {
            logWarn("no session model to remember; skipping", sessionID)
            markProcessed(state, messageID, 500, sessionID)
            return
          }
          const start = startIndexFor(session.model, chain)
          const attempted = new Set([modelKey(originalModel)])
          const cooledOut = { allCooled: false }
          const started = await tryFallback({
            sessionID,
            session,
            messages,
            pending: undefined,
            originalModel,
            startIndex: start,
            detection,
            messageID,
            attemptedOut: attempted,
            cooledOut,
          })
          if (started || !cooledOut.allCooled) {
            markProcessed(state, messageID, 500, sessionID)
          }
          if (started) return

          logWarn("chain exhausted without working fallback", sessionID, `original=${formatModel(originalModel)}`)
          await restoreOriginal(sessionID, { originalModel, attempted }, "exhausted")
          return
        }

        // -----------------------------------------------------------------
        // Case B: a fallback is pending -> restore or continue the chain.
        // -----------------------------------------------------------------
        if (!detection.refused) {
          markProcessed(state, messageID, 500, sessionID)
          const restored = await restoreOriginal(sessionID, pending, "answer-ok")
          if (restored) state.pending.delete(sessionID)
          return
        }

        // Same refused message re-delivered by a duplicate hook call: ignore.
        if (pending.refusedMessageID === messageID || isProcessed(state, messageID, sessionID)) return

        markProcessed(state, messageID, 500, sessionID)
        const started = await tryFallback({
          sessionID,
          session,
          messages,
          pending,
          originalModel: pending.originalModel,
          startIndex: 0,
          detection,
          messageID,
        })
        if (started) return

        // Chain exhausted: restore the original model and clear pending on success.
        pending.currentIndex = chain.length
        const restored = await restoreOriginal(sessionID, pending, "exhausted")
        if (restored) state.pending.delete(sessionID)
        logWarn("chain exhausted", sessionID, `original=${formatModel(pending.originalModel)}`, `msg=${messageID}`)
      } catch (error) {
        logError("idle handler error", sessionID, error instanceof Error ? error.stack || error.message : String(error))
      } finally {
        state.busy.delete(sessionID)
      }
    }

    const idleHook = ctx.session.hook("experimental.idle", handleIdle)

    let controller
    if (typeof ctx?.event?.subscribe === "function") {
      try {
        controller = new AbortController()
        const iterable = ctx.event.subscribe({
          types: ["session.deleted", "session.archived"],
          signal: controller.signal,
        })
        void (async () => {
          try {
            for await (const event of iterable) {
              try {
                const data = unwrapData(event?.data ?? event)
                const sid = data?.sessionID ?? data?.sessionId ?? data?.session?.id ?? data?.id
                if (typeof sid === "string" && sid) state.pending.delete(sid)
              } catch (eventError) {
                logWarn("event.subscribe malformed event ignored", errorMessage(eventError))
              }
            }
          } catch (error) {
            if (!controller.signal.aborted) {
              logWarn("event.subscribe stream ended", errorMessage(error))
            }
          }
        })()
      } catch (error) {
        logWarn("event.subscribe unavailable (TTL fallback only)", errorMessage(error))
      }
    }

    return () => {
      controller?.abort()
      try {
        if (typeof idleHook === "function") idleHook()
        else if (typeof idleHook?.dispose === "function") idleHook.dispose()
      } catch (error) {
        logWarn("idle hook dispose failed", errorMessage(error))
      }
    }
  },
}
