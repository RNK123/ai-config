// Delegation guard for OpenCode V2.
//
// Enforces the delegation rules of ~/.config/opencode/AGENTS.md on primary
// (top-level) sessions: the primary agent must orchestrate and delegate the
// work to the `subagent` tool instead of doing the work solo.
//
// - tool hook "execute.before" counts direct tool calls per session:
//     * delegation (subagent/task)                 -> always allowed (resets on execute.after if not errored)
//     * exempt (skill/question/todowrite/...)      -> always allowed, not counted
//     * recon (read/grep/glob/webfetch/websearch)  -> counted vs maxRecon
//     * stateful (shell/edit/write/execute/...)    -> counted vs maxStateful
//     * unknown tools                              -> treated as stateful
// - tool hook "execute.after" resets counters after a delegation call succeeds
//   (never when blocked by another plugin or returning status="error").
// - session hook "prompt" resets the counters when a new user prompt arrives.
//
// Subagent sessions (parentID set) are never guarded.

const LOG_PREFIX = "[delegation-guard]"
const DEFAULT_MAX_STATEFUL = 3
const DEFAULT_MAX_RECON = 4
const MAX_TRACKED_SESSIONS = 500

const DELEGATION_TOOLS = new Set(["subagent", "task"])
const EXEMPT_TOOLS = new Set(["skill", "question", "todowrite", "todoread", "list"])
const RECON_TOOLS = new Set(["read", "grep", "glob", "webfetch", "websearch"])
const STATEFUL_TOOLS = new Set(["shell", "edit", "write", "execute", "apply_patch", "patch", "bash"])

function logInfo(...args: any[]) {
  console.log(LOG_PREFIX, ...args)
}

function logWarn(...args: any[]) {
  console.log(LOG_PREFIX, ...args)
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

function positiveInt(value: unknown, fallback: number) {
  return typeof value === "number" && Number.isInteger(value) && value > 0 ? value : fallback
}

function unwrapData(result: any) {
  return result?.data ?? result
}

function toolName(event: any) {
  const raw = event?.tool ?? event?.name
  return typeof raw === "string" && raw ? raw.toLowerCase() : ""
}

function sessionIDOf(event: any) {
  const raw = event?.sessionID ?? event?.sessionId ?? event?.session?.id
  return typeof raw === "string" && raw ? raw : ""
}

export default {
  id: "delegation-guard",
  setup(ctx: any) {
    const options = ctx?.options ?? {}
    if (options.enabled === false) {
      logInfo("disabled via options.enabled=false")
      return () => {}
    }

    const maxStateful = positiveInt(options.maxStateful, DEFAULT_MAX_STATEFUL)
    const maxRecon = positiveInt(options.maxRecon, DEFAULT_MAX_RECON)

    logInfo("loaded", `maxStateful=${maxStateful}`, `maxRecon=${maxRecon}`)

    // sessionID -> { stateful, recon } counters for the current delegation cycle.
    const counters = new Map<string, { stateful: number; recon: number }>()
    // sessionID -> true (primary) / false (subagent). parentID is immutable.
    const primaryCache = new Map<string, boolean>()

    function getCounters(sessionID: string) {
      let entry = counters.get(sessionID)
      if (!entry) {
        if (counters.size >= MAX_TRACKED_SESSIONS) {
          const oldest = counters.keys().next().value as string | undefined
          if (oldest !== undefined) counters.delete(oldest)
        }
        entry = { stateful: 0, recon: 0 }
        counters.set(sessionID, entry)
      }
      return entry
    }

    function resetCounters(sessionID: string, reason: string) {
      const entry = counters.get(sessionID)
      if (!entry || (entry.stateful === 0 && entry.recon === 0)) return
      counters.set(sessionID, { stateful: 0, recon: 0 })
      logInfo("reset", `session=${sessionID}`, reason, `(was stateful=${entry.stateful} recon=${entry.recon})`)
    }

    // Returns true for top-level (primary) sessions, false for subagent
    // sessions. Fails open (returns false = do not block) when the lookup
    // errors so subagent sessions are never falsely blocked.
    async function isPrimarySession(sessionID: string): Promise<boolean> {
      const cached = primaryCache.get(sessionID)
      if (cached !== undefined) return cached
      try {
        const res = await ctx.session.get({ sessionID })
        const session = unwrapData(res)
        if (!session || typeof session !== "object") {
          logWarn("session lookup returned no session (fail-open: skip guard)", `session=${sessionID}`)
          return false
        }
        const primary = !session.parentID
        if (primaryCache.size >= MAX_TRACKED_SESSIONS) {
          const oldest = primaryCache.keys().next().value as string | undefined
          if (oldest !== undefined) primaryCache.delete(oldest)
        }
        primaryCache.set(sessionID, primary)
        return primary
      } catch (error) {
        logWarn("session lookup failed (fail-open: skip guard)", `session=${sessionID}`, errorMessage(error))
        return false
      }
    }

    async function beforeTool(event: any) {
      const name = toolName(event)
      const sessionID = sessionIDOf(event)

      if (!sessionID) return
      if (DELEGATION_TOOLS.has(name)) {
        // Delegation is always allowed; counters reset in execute.after only
        // once the call actually succeeds (not rejected by another plugin).
        return
      }
      if (EXEMPT_TOOLS.has(name)) return
      if (!(await isPrimarySession(sessionID))) return

      const kind = RECON_TOOLS.has(name) ? "recon" : "stateful"
      const limit = kind === "recon" ? maxRecon : maxStateful
      const entry = getCounters(sessionID)
      const used = entry[kind]
      const total = entry.stateful + entry.recon

      if (used >= limit) {
        logInfo("blocked", `session=${sessionID}`, `tool=${name || "(unknown)"}`, `${kind}=${used}/${limit}`)
        throw new Error(
          `[delegation-guard] Délégation obligatoire (AGENTS.md) : tu as déjà fait ${total} appels directs ` +
            `(${kind}: ${used}/${limit}) dans cette session primaire sans déléguer. ` +
            `Tu ne dois pas faire le travail en solo. Appelle immédiatement l'outil subagent pour déléguer ` +
            `le travail restant à un worker (ou architect/vision/mega/fast/etc.), puis reprends. ` +
            `Les compteurs seront remis à zéro après l'appel subagent.`,
        )
      }

      entry[kind] = used + 1
      logInfo("counted", `session=${sessionID}`, `tool=${name || "(unknown)"}`, `${kind}=${used + 1}/${limit}`)
    }

    function afterTool(event: any) {
      try {
        const name = toolName(event)
        if (!DELEGATION_TOOLS.has(name)) return
        const sessionID = sessionIDOf(event)
        if (!sessionID) return
        if (event?.status === "error" || Boolean(event?.error)) {
          logInfo("skip-reset", `session=${sessionID}`, `tool=${name}`, `status=${String(event?.status ?? "error")}`)
          return
        }
        resetCounters(sessionID, `after subagent (${name})`)
      } catch (error) {
        logWarn("afterTool hook error (ignored)", errorMessage(error))
      }
    }

    async function onPrompt(event: any) {
      try {
        const sessionID = sessionIDOf(event)
        if (!sessionID) return
        if (!(await isPrimarySession(sessionID))) return
        resetCounters(sessionID, "new user prompt")
      } catch (error) {
        // Never throw from the prompt hook.
        logWarn("prompt hook error (ignored)", errorMessage(error))
      }
    }

    return Promise.all([
      ctx.tool.hook("execute.before", beforeTool),
      ctx.tool.hook("execute.after", afterTool),
      ctx.session.hook("prompt", onPrompt),
    ]).then((registrations) => () => {
      counters.clear()
      primaryCache.clear()
      for (const r of registrations) {
        try {
          if (typeof r?.dispose === "function") void r.dispose()
        } catch {
          /* ignore */
        }
      }
    })
  },
}
