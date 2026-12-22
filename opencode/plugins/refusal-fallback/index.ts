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
  latestAssistant,
  modelKey,
  normalizeOptions,
  resolveOriginalModel,
  sameModel,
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

function envDisabled() {
  const raw = String(process.env.REFUSAL_FALLBACK_DISABLED || "").toLowerCase()
  return raw === "1" || raw === "true"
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
    if (!options.enabled) {
      logInfo("disabled via options.enabled=false")
      return () => {}
    }

    const chain = options.chain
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

    // Try chain candidates from `startIndex`, handling compaction-portability
    // checks, model switches and the synthetic retry message.
    async function tryFallback({ sessionID, messages, pending, originalModel, startIndex, detection, messageID }) {
      const bindings = collectCompactionBindings(messages)
      let index = startIndex

      while (index < chain.length) {
        const candidate = chain[index]
        const candidateKey = modelKey(candidate)

        if (pending) {
          if (candidateKey === modelKey(pending.originalModel) || pending.attempted?.has(candidateKey)) {
            index += 1
            continue
          }
        } else if (sameModel(candidate, originalModel)) {
          index += 1
          continue
        }

        const compatible = candidateCompactionCompatible(bindings, candidate)
        if (!compatible.ok) {
          logWarn("skip fallback candidate", sessionID, formatModel(candidate), `reason=${compatible.reason}`)
          index += 1
          continue
        }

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
          if (switched && pending) {
            if (!(pending.attempted instanceof Set)) pending.attempted = new Set()
            pending.attempted.add(candidateKey)
          }
          index += 1
        }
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
      prunePending(state)
      try {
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
          if (!detection.refused || isProcessed(state, messageID)) return
          if (chain.length === 0) {
            markProcessed(state, messageID)
            return
          }
          const originalModel = resolveOriginalModel(undefined, session.model)
          if (!originalModel || !originalModel.providerID || !originalModel.id) {
            logWarn("no session model to remember; skipping", sessionID)
            markProcessed(state, messageID)
            return
          }
          const start = startIndexFor(session.model, chain)
          const started = await tryFallback({
            sessionID,
            messages,
            pending: undefined,
            originalModel,
            startIndex: start,
            detection,
            messageID,
          })
          markProcessed(state, messageID)
          if (started) return

          logWarn("chain exhausted without working fallback", sessionID, `original=${formatModel(originalModel)}`)
          const current = await getSession(sessionID)
          if (current && !sameModel(current.model, originalModel)) {
            try {
              await switchModel(sessionID, originalModel)
              logInfo("restored model", sessionID, formatModel(originalModel), `(was ${formatModel(current.model)})`, "exhausted")
            } catch (error) {
              logError("restore failed", sessionID, formatModel(originalModel), errorMessage(error))
            }
          }
          return
        }

        // -----------------------------------------------------------------
        // Case B: a fallback is pending -> restore or continue the chain.
        // -----------------------------------------------------------------
        if (!detection.refused) {
          markProcessed(state, messageID)
          const restored = await restoreOriginal(sessionID, pending, "answer-ok")
          if (restored) state.pending.delete(sessionID)
          return
        }

        // Same refused message re-delivered by a duplicate hook call: ignore.
        if (pending.refusedMessageID === messageID || isProcessed(state, messageID)) return

        markProcessed(state, messageID)
        const nextStart = (typeof pending.currentIndex === "number" ? pending.currentIndex : -1) + 1
        const started = await tryFallback({
          sessionID,
          messages,
          pending,
          originalModel: pending.originalModel,
          startIndex: nextStart,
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

    ctx.session.hook("experimental.idle", handleIdle)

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
              const data = unwrapData(event?.data ?? event)
              const sid = data?.sessionID ?? data?.sessionId ?? data?.session?.id ?? data?.id
              if (typeof sid === "string" && sid) state.pending.delete(sid)
            }
          } catch {
            /* stream aborted or unsupported event type */
          }
        })()
      } catch (error) {
        logWarn("event.subscribe unavailable (TTL fallback only)", errorMessage(error))
      }
    }

    return () => {
      controller?.abort()
      // Hook is disposed by the runtime; shared state persists across reloads.
    }
  },
}
