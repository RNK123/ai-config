// Delegation guard for OpenCode V2: enforces primary-session turn budgets
// (2 stateful / 3 recon / 4 total), shell safety, edit line-number sanitizing,
// image dedup, universal loop breaking, and Tier-0 free-router nudges.

import { existsSync, readFileSync, statSync } from "node:fs"
import { dirname, resolve } from "node:path"
import {
  IMAGE_IN_FLIGHT_TTL_MS,
  collectImageBackgroundNotices,
  extractGenerateImageCall,
  extractStartedImageJobID,
} from "./image-dedup.ts"
import { createLoopGuard } from "./loop-guard.ts"
import {
  detectOpenCodeSecretScrape,
  detectUnboundedRootScan,
  isOpenCodeSessionControl,
  isReadOnlyShellCommand,
  shellCommandOf,
} from "./shell-safety.ts"

export {
  detectOpenCodeSecretScrape,
  detectUnboundedRootScan,
  isOpenCodeSessionControl,
  isReadOnlyShellCommand,
}

const SHARED_PRIMARY_CACHE_KEY = Symbol.for("opencode.primary-session-cache.v1")
function getSharedPrimaryCache(): Map<string, { primary: boolean; parentID: string }> {
  const g = globalThis as any
  if (!(g[SHARED_PRIMARY_CACHE_KEY] instanceof Map)) {
    g[SHARED_PRIMARY_CACHE_KEY] = new Map<string, { primary: boolean; parentID: string }>()
  }
  return g[SHARED_PRIMARY_CACHE_KEY]
}

const LOG_PREFIX = "[delegation-guard]"
const DEFAULT_MAX_STATEFUL = 2
const DEFAULT_MAX_RECON = 3
const DEFAULT_MAX_TOTAL = 4
const MAX_TRACKED_SESSIONS = 500
const TIER0_ANALYZE_TTL_MS = 30 * 60_000
const TIER0_CODEGRAPH_TTL_MS = 20 * 60_000
const TIER0_NUDGE_WINDOW_MS = 10 * 60_000
const TIER0_READ_LARGE_LINES = 200
const TIER0_READ_TINY_LINES = 35
const TIER0_READ_TINY_BYTES = 1536
const TIER0_READ_STREAK_DISTINCT = 3
const TIER0_DIFF_LARGE_LINES = 150

const DELEGATION_TOOLS = new Set(["subagent", "task", "delegate_task"])
const EXEMPT_TOOLS = new Set([
  "skill", "question", "todowrite", "todoread", "list",
  "orchestrator_capabilities", "task_status", "task_cancel",
  "t3_thread_read", "t3_thread_list", "t3_environment_read",
])
const T3_DELEGATION_RE = /(?:^|[_:])delegate_task$/i
const T3_EXEMPT_RE = /(?:^|[_:])(?:orchestrator_capabilities|task_status|task_cancel|t3_thread_read|t3_thread_list|t3_environment_read)$/i
const RECON_TOOLS = new Set(["read", "grep", "glob", "webfetch", "websearch"])
const SHELL_TOOLS = new Set(["shell", "bash"])

const isDelegationTool = (name: string) => DELEGATION_TOOLS.has(name) || T3_DELEGATION_RE.test(name)
const isExemptTool = (name: string) => EXEMPT_TOOLS.has(name) || T3_EXEMPT_RE.test(name)
const isReconTool = (name: string) => RECON_TOOLS.has(name) || name.includes("codegraph")

const EDIT_LINE_PREFIX_RE = /(?:^|\n)\s*\d+: /
const EDIT_LINE_NUM_START_RE = /^\s*(\d+): /
const MAX_EDIT_SANITIZE_BYTES = 4 * 1024 * 1024

export function sanitizeEditLineNumberPrefixes(event: any): boolean {
  const input = event?.input
  if (!input || typeof input !== "object") return false
  const oldStr = input.oldString
  const filePath = input.filePath || input.path
  if (typeof oldStr !== "string" || typeof filePath !== "string" || !oldStr || !filePath) return false
  if (!EDIT_LINE_PREFIX_RE.test(oldStr)) return false

  let content: string
  try {
    const st = statSync(filePath)
    if (!st.isFile() || st.size > MAX_EDIT_SANITIZE_BYTES) return false
    content = readFileSync(filePath, "utf8")
  } catch {
    return false
  }
  if (content.includes(oldStr)) return false

  const oldNums: number[] = []
  const strippedOld = oldStr
    .split("\n")
    .map((line) => {
      const m = EDIT_LINE_NUM_START_RE.exec(line)
      if (!m) return line
      oldNums.push(Number(m[1]))
      return line.slice(m[0].length)
    })
    .join("\n")

  if (!strippedOld || strippedOld === oldStr || oldNums.length === 0) return false
  const firstIdx = content.indexOf(strippedOld)
  if (firstIdx === -1 || (!input.replaceAll && content.lastIndexOf(strippedOld) !== firstIdx)) return false

  input.oldString = strippedOld
  if (typeof input.newString === "string" && EDIT_LINE_PREFIX_RE.test(input.newString)) {
    const minLn = Math.min(...oldNums) - 25
    const maxLn = Math.max(...oldNums) + 50
    input.newString = input.newString
      .split("\n")
      .map((line) => {
        const m = EDIT_LINE_NUM_START_RE.exec(line)
        if (!m) return line
        const n = Number(m[1])
        return n >= minLn && n <= maxLn ? line.slice(m[0].length) : line
      })
      .join("\n")
  }
  return true
}

function touchLRU<V>(map: Map<string, V>, key: string, factory: () => V, max = MAX_TRACKED_SESSIONS): V {
  let val = map.get(key)
  if (val !== undefined) {
    map.delete(key)
    map.set(key, val)
    return val
  }
  if (map.size >= max) {
    const oldest = map.keys().next().value
    if (oldest !== undefined) map.delete(oldest)
  }
  val = factory()
  map.set(key, val)
  return val
}

function eventOutput(event: any): string {
  if (typeof event?.output === "string") return event.output
  if (typeof event?.result?.output === "string") return event.result.output
  return ""
}

const logInfo = (...args: any[]) => console.log(LOG_PREFIX, ...args)
const logWarn = (...args: any[]) => console.warn(LOG_PREFIX, ...args)
const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))
const positiveInt = (value: unknown, fallback: number) =>
  typeof value === "number" && Number.isInteger(value) && value > 0 ? value : fallback
const unwrapData = (result: any) => result?.data ?? result
const toolName = (event: any) => {
  const raw = event?.tool ?? event?.name
  return typeof raw === "string" && raw ? raw.toLowerCase() : ""
}
const sessionIDOf = (event: any) => {
  const raw = event?.sessionID ?? event?.sessionId ?? event?.session?.id
  return typeof raw === "string" && raw ? raw : ""
}

function countTextLines(text: string, cap: number): number {
  if (!text) return 0
  let lines = 1
  let idx = -1
  while ((idx = text.indexOf("\n", idx + 1)) !== -1) {
    if (++lines >= cap) break
  }
  return lines
}

function normalizePathKey(rawPath: string): string {
  const trimmed = rawPath.trim()
  if (!trimmed) return ""
  try {
    return resolve(trimmed)
  } catch {
    return trimmed
  }
}

function measureFileMeta(rawPath: string, lineCap = TIER0_READ_LARGE_LINES + 1): { lines: number; bytes: number } | null {
  try {
    const st = statSync(rawPath)
    if (!st.isFile() || st.size > 2 * 1024 * 1024) return null
    const content = readFileSync(rawPath, "utf8")
    return { lines: countTextLines(content, lineCap), bytes: st.size }
  } catch {
    return null
  }
}

function findCodegraphRoot(startDir: string): string | null {
  let cur = normalizePathKey(startDir)
  if (!cur) return null
  try {
    if (existsSync(cur) && statSync(cur).isFile()) cur = dirname(cur)
  } catch {
    /* ignore */
  }
  for (let i = 0; i < 6; i++) {
    if (existsSync(resolve(cur, ".codegraph", "codegraph.db")) || existsSync(resolve(cur, ".codegraph"))) return cur
    const parent = dirname(cur)
    if (!parent || parent === cur) break
    cur = parent
  }
  return null
}

type Tier0SessionState = {
  recentReadPaths: Set<string>
  analyzedPaths: Map<string, number>
  lastAnalyzeAllAt: number
  lastCodegraphAt: number
  lastDiffReviewAt: number
  lastNudgeAt: Map<string, number>
}

type InFlightImageJob = { startedAt: number; signature: string; jobID: string }
type SessionImageState = {
  inFlightByPath: Map<string, InFlightImageJob>
  completedSignatures: Map<string, { basePath: string; completedAt: number }>
}

export default {
  id: "delegation-guard",
  setup(ctx: any) {
    const options = ctx?.options ?? {}
    if (options.enabled === false) {
      logInfo("disabled via options.enabled=false")
      return () => {}
    }
    if (!ctx.session && ctx?.client?.session) ctx.session = ctx.client.session

    const maxStateful = positiveInt(options.maxStateful, DEFAULT_MAX_STATEFUL)
    const maxRecon = positiveInt(options.maxRecon, DEFAULT_MAX_RECON)
    const maxTotal = positiveInt(options.maxTotal, DEFAULT_MAX_TOTAL)
    logInfo("loaded", `maxStateful=${maxStateful}`, `maxRecon=${maxRecon}`, `maxTotal=${maxTotal}`)

    const counters = new Map<string, { stateful: number; recon: number }>()
    const primaryCache = new Map<string, boolean>()
    const ownedSharedPrimaryKeys = new Set<string>()
    const subagentRefusedSessions = new Set<string>()
    const primaryInFlight = new Map<string, Promise<boolean>>()
    const loopGuard = createLoopGuard(options.loopGuard)
    const tier0BySession = new Map<string, Tier0SessionState>()
    const imageStateBySession = new Map<string, SessionImageState>()

    const getImageState = (sid: string) =>
      touchLRU(imageStateBySession, sid, () => ({ inFlightByPath: new Map(), completedSignatures: new Map() }))
    const getCounters = (sid: string) =>
      touchLRU(counters, sid, () => ({ stateful: 0, recon: 0 }))
    const getTier0State = (sid: string) =>
      touchLRU(tier0BySession, sid, () => ({
        recentReadPaths: new Set(),
        analyzedPaths: new Map(),
        lastAnalyzeAllAt: 0,
        lastCodegraphAt: 0,
        lastDiffReviewAt: 0,
        lastNudgeAt: new Map(),
      }))

    function clearState() {
      counters.clear()
      primaryCache.clear()
      const sharedMap = getSharedPrimaryCache()
      for (const sid of ownedSharedPrimaryKeys) sharedMap.delete(sid)
      ownedSharedPrimaryKeys.clear()
      subagentRefusedSessions.clear()
      imageStateBySession.clear()
      tier0BySession.clear()
      loopGuard.clear()
    }

    async function reconcileInFlightImageJobs(sessionID: string, st: SessionImageState, now: number) {
      if (st.inFlightByPath.size === 0) return
      let notices: ReturnType<typeof collectImageBackgroundNotices> = []
      if (typeof ctx?.session?.context === "function") {
        try {
          const raw = await ctx.session.context({ sessionID })
          const list = Array.isArray(raw) ? raw : Array.isArray(raw?.data) ? raw.data : []
          notices = collectImageBackgroundNotices(list)
        } catch {
          // Best-effort; TTL bounds stale in-flight entries.
        }
      }

      for (const [basePath, job] of Array.from(st.inFlightByPath.entries())) {
        const match = notices.find((n) => {
          if (job.jobID && n.jobID) return n.jobID === job.jobID
          return basePath !== "__default__" && n.basePath === basePath && (n.createdAt === 0 || n.createdAt >= job.startedAt - 1000)
        })
        if (match) {
          st.inFlightByPath.delete(basePath)
          if (match.state === "completed") st.completedSignatures.set(job.signature, { basePath, completedAt: now })
          continue
        }
        if (now - job.startedAt >= IMAGE_IN_FLIGHT_TTL_MS) st.inFlightByPath.delete(basePath)
      }
    }

    function resetCounters(sessionID: string, reason: string) {
      tier0BySession.get(sessionID)?.recentReadPaths.clear()
      const entry = counters.get(sessionID)
      if (!entry || (entry.stateful === 0 && entry.recon === 0)) return
      counters.set(sessionID, { stateful: 0, recon: 0 })
      logInfo("reset", `session=${sessionID}`, reason, `(was stateful=${entry.stateful} recon=${entry.recon})`)
    }

    function isPathAnalyzed(st: Tier0SessionState, normPath: string, now: number): boolean {
      if (st.lastAnalyzeAllAt > 0 && now - st.lastAnalyzeAllAt <= TIER0_ANALYZE_TTL_MS) return true
      if (!normPath) return false
      const ts = st.analyzedPaths.get(normPath)
      if (ts === undefined) return false
      if (now - ts > TIER0_ANALYZE_TTL_MS) { st.analyzedPaths.delete(normPath); return false }
      return true
    }

    function shouldEmitTier0Nudge(st: Tier0SessionState, kind: string, now: number): boolean {
      const prev = st.lastNudgeAt.get(kind) ?? 0
      if (prev > 0 && now - prev < TIER0_NUDGE_WINDOW_MS) return false
      st.lastNudgeAt.set(kind, now)
      return true
    }

    function appendTier0Reminder(event: any, reminder: string) {
      const target = typeof event?.output === "string"
        ? event
        : event?.result && typeof event.result.output === "string"
          ? event.result
          : null
      if (target && !target.output.includes(reminder)) {
        target.output = target.output ? `${target.output}\n\n${reminder}` : reminder
      }
    }

    function applyTier0AfterTool(event: any, name: string, sessionID: string) {
      if (process.env.OPENCODE_HEADLESS_WORKER === "1") return
      const now = Date.now()
      const st = getTier0State(sessionID)
      const ok = event?.status !== "error" && !event?.error
      const input = event?.input && typeof event.input === "object" ? event.input : {}
      const cmd = SHELL_TOOLS.has(name) ? shellCommandOf(event) : ""

      if (ok) {
        if (name.includes("free_analyze_files")) {
          const paths = Array.isArray(input.paths) ? input.paths : []
          if (paths.length === 0) st.lastAnalyzeAllAt = now
          for (const p of paths) {
            if (typeof p === "string" && p.trim()) st.analyzedPaths.set(normalizePathKey(p), now)
          }
          st.recentReadPaths.clear()
          return
        }
        if (SHELL_TOOLS.has(name) && /\bfree-router\b/.test(cmd)) {
          if (/\banalyze\b/.test(cmd)) { st.lastAnalyzeAllAt = now; st.recentReadPaths.clear(); return }
          if (/\b(?:review|ask)\b/.test(cmd) && /--diff/.test(cmd)) { st.lastDiffReviewAt = now; return }
        }
        if (name.includes("codegraph") || (SHELL_TOOLS.has(name) && /\bcodegraph\s+explore\b/.test(cmd))) {
          st.lastCodegraphAt = now
          return
        }
      }

      if (name === "read") {
        const rawPath = String(input.filePath ?? input.path ?? "").trim()
        const normPath = normalizePathKey(rawPath)
        const limitVal = Number(input.limit)
        const hasLimit = Number.isFinite(limitVal) && limitVal > 0
        const hasOffset = input.offset != null
        const meta = rawPath ? measureFileMeta(rawPath) : null
        const outLines = countTextLines(eventOutput(event), TIER0_READ_LARGE_LINES + 1)
        const isTiny =
          (meta != null && meta.lines <= TIER0_READ_TINY_LINES && meta.bytes <= TIER0_READ_TINY_BYTES) ||
          (hasLimit && limitVal <= TIER0_READ_TINY_LINES)
        const isLarge =
          (hasLimit && limitVal > TIER0_READ_LARGE_LINES) ||
          (!hasLimit && !hasOffset && meta != null && meta.lines > TIER0_READ_LARGE_LINES) ||
          outLines > TIER0_READ_LARGE_LINES

        if (!isTiny && normPath) st.recentReadPaths.add(normPath)
        if (
          !isPathAnalyzed(st, normPath, now) &&
          (isLarge || st.recentReadPaths.size >= TIER0_READ_STREAK_DISTINCT) &&
          shouldEmitTier0Nudge(st, "read", now)
        ) {
          logInfo("tier0-nudge", `session=${sessionID}`, isLarge ? "large-read" : `distinct-reads=${st.recentReadPaths.size}`)
          appendTier0Reminder(
            event,
            `[delegation-guard] Tier 0 ($0 quota) : pour les lectures >200L ou multi-fichiers (≥3 fichiers), ` +
              `passe d'abord par \`~/.local/bin/free-router analyze -i "<question>" <fichiers...>\` ` +
              `(ou MCP \`free_analyze_files\`) avant de lire des tranches ciblées.`,
          )
        }
        return
      }

      const isRawSearch =
        name === "grep" ||
        name === "glob" ||
        (SHELL_TOOLS.has(name) && /\b(?:rg|grep|egrep|fgrep|bgrep|find|fd|bfd)\b/.test(cmd) && !/\bcodegraph\b/.test(cmd))
      if (isRawSearch) {
        const searchRoot = String(
          event?.cwd ?? input.path ?? input.directory ?? ctx?.directory ?? ctx?.location?.directory ?? process.cwd(),
        )
        if (
          findCodegraphRoot(searchRoot) &&
          now - st.lastCodegraphAt > TIER0_CODEGRAPH_TTL_MS &&
          shouldEmitTier0Nudge(st, "codegraph-before-grep", now)
        ) {
          logInfo("tier0-nudge", `session=${sessionID}`, "codegraph-before-grep")
          appendTier0Reminder(
            event,
            `[delegation-guard] CodeGraph disponible (\`.codegraph/\`) : lance \`codegraph explore "<requête>"\` ` +
              `(ou MCP \`codegraph_explore\`) avant \`grep\`/\`rg\`/\`read\`.`,
          )
        }
        return
      }

      if (
        SHELL_TOOLS.has(name) &&
        /\bgit\s+(?:-\S+\s+)*diff\b/.test(cmd) &&
        !/--(?:stat|numstat|shortstat|name-only|name-status|quiet|check)\b/.test(cmd) &&
        countTextLines(eventOutput(event), TIER0_DIFF_LARGE_LINES + 1) > TIER0_DIFF_LARGE_LINES &&
        now - st.lastDiffReviewAt > TIER0_ANALYZE_TTL_MS &&
        shouldEmitTier0Nudge(st, "large-diff-review", now)
      ) {
        logInfo("tier0-nudge", `session=${sessionID}`, "large-diff-review")
        appendTier0Reminder(
          event,
          `[delegation-guard] Diff >150L détecté : délègue la première passe de revue à \`~/.local/bin/free-router review --diff\` ` +
            `(ou \`free-router ask --diff\`, $0 quota).`,
        )
      }
    }

    async function isPrimarySession(sessionID: string): Promise<boolean> {
      if (subagentRefusedSessions.has(sessionID)) return false
      const cached = primaryCache.get(sessionID)
      if (cached !== undefined) return touchLRU(primaryCache, sessionID, () => cached)
      const shared = getSharedPrimaryCache().get(sessionID)
      if (shared !== undefined) {
        primaryCache.set(sessionID, shared.primary)
        return shared.primary
      }
      const existing = primaryInFlight.get(sessionID)
      if (existing) return existing
      const lookup = (async (): Promise<boolean> => {
        try {
          const session = unwrapData(await ctx.session.get({ sessionID }))
          if (!session || typeof session !== "object") {
            logWarn("session lookup returned no session (fail-open: skip guard)", `session=${sessionID}`)
            return false
          }
          const parentID = typeof session.parentID === "string" ? session.parentID : ""
          const primary = !parentID
          touchLRU(primaryCache, sessionID, () => primary)
          touchLRU(getSharedPrimaryCache(), sessionID, () => ({ primary, parentID }))
          ownedSharedPrimaryKeys.add(sessionID)
          return primary
        } catch (error) {
          logWarn("session lookup failed (fail-open: skip guard)", `session=${sessionID}`, errorMessage(error))
          return false
        } finally {
          primaryInFlight.delete(sessionID)
        }
      })()
      primaryInFlight.set(sessionID, lookup)
      return lookup
    }

    async function beforeTool(event: any) {
      const name = toolName(event)
      if (SHELL_TOOLS.has(name)) {
        const cmd = shellCommandOf(event)
        const scanErr = detectUnboundedRootScan(cmd)
        if (scanErr) {
          logWarn("blocked-unsafe-shell", `session=${sessionIDOf(event) || "?"}`, "unbounded-root-scan")
          throw new Error(scanErr)
        }
        const secretErr = detectOpenCodeSecretScrape(cmd)
        if (secretErr) {
          logWarn("blocked-unsafe-shell", `session=${sessionIDOf(event) || "?"}`, "opencode-secret-scrape")
          throw new Error(secretErr)
        }
      }

      const imgCall = extractGenerateImageCall(name, event?.input)
      if (imgCall) {
        const imgSessionID = sessionIDOf(event)
        if (imgSessionID) {
          const st = getImageState(imgSessionID)
          const now = Date.now()
          await reconcileInFlightImageJobs(imgSessionID, st, now)

          const inFlight = st.inFlightByPath.get(imgCall.basePath)
          if (inFlight) {
            logWarn("blocked-duplicate-image-inflight", `session=${imgSessionID}`, `path=${imgCall.basePath}`)
            throw new Error(
              `[delegation-guard] Une génération d'image pour "${imgCall.basePath}" est déjà en cours en arrière-plan${inFlight.jobID ? ` (${inFlight.jobID})` : ""}. ` +
                `Ne relance pas generate_image et ne vérifie pas le dossier : termine ton tour maintenant (sans appel d'outil) ` +
                `pour recevoir la notification automatique <background-result>.`,
            )
          }
          const completed = st.completedSignatures.get(imgCall.signature)
          if (completed) {
            logWarn("blocked-duplicate-image-replay", `session=${imgSessionID}`, `path=${imgCall.basePath}`)
            throw new Error(
              `[delegation-guard] Cet appel generate_image identique a déjà réussi pour "${completed.basePath}". ` +
                `Ne répète pas exactement le même appel en boucle : lis l'image produite et réponds, ` +
                `ou modifie le prompt, le modèle ou le chemin si tu veux réellement générer une nouvelle variante.`,
            )
          }
          st.inFlightByPath.set(imgCall.basePath, { startedAt: now, signature: imgCall.signature, jobID: "" })
        }
      }

      if (name === "edit" && sanitizeEditLineNumberPrefixes(event)) {
        logInfo("sanitized-edit-line-numbers", `session=${sessionIDOf(event) || "?"}`)
      }

      loopGuard.beforeTool(event)

      if (process.env.OPENCODE_HEADLESS_WORKER === "1") return
      const sessionID = sessionIDOf(event)
      if (!sessionID || isDelegationTool(name) || isExemptTool(name)) return
      if (!(await isPrimarySession(sessionID))) return

      if (SHELL_TOOLS.has(name) && isOpenCodeSessionControl(shellCommandOf(event))) {
        logInfo("exempt-session-control", `session=${sessionID}`, `tool=${name}`)
        return
      }

      const kind =
        isReconTool(name) || (SHELL_TOOLS.has(name) && isReadOnlyShellCommand(shellCommandOf(event)))
          ? "recon"
          : "stateful"
      const limit = kind === "recon" ? maxRecon : maxStateful
      const entry = getCounters(sessionID)
      const used = entry[kind]
      const total = entry.stateful + entry.recon

      if (used >= limit || total >= maxTotal) {
        logInfo("blocked", `session=${sessionID}`, `tool=${name || "(unknown)"}`, used >= limit ? `${kind}=${used}/${limit}` : `total=${total}/${maxTotal}`)
        throw new Error(
          `[delegation-guard] Délégation obligatoire (AGENTS.md) : tu as déjà fait ${total}/${maxTotal} appels directs ` +
            `(${kind}: ${used}/${limit}) dans cette session primaire sans déléguer. ` +
            `Ne fais pas le travail en solo. Appelle immédiatement \`subagent\` avec le bon spécialiste : ` +
            `\`explore\` (lecture/vérif/recon, 15 étapes), \`vision\` (images/captures/PDF/UI), ` +
            `\`worker\` (shell/édition), \`architect\` (architecture/déblocage), ou \`mega\` (gros logs). ` +
            `Les compteurs seront remis à zéro après l'appel \`subagent\`.`,
        )
      }

      entry[kind] = used + 1
      logInfo("counted", `session=${sessionID}`, `tool=${name || "(unknown)"}`, `${kind}=${used + 1}/${limit}`, `total=${total + 1}/${maxTotal}`)
    }

    function afterTool(event: any) {
      try {
        const name = toolName(event)
        const sessionID = sessionIDOf(event)
        if (!sessionID) return

        loopGuard.afterTool(event)
        applyTier0AfterTool(event, name, sessionID)

        const imgCall = extractGenerateImageCall(name, event?.input)
        if (imgCall) {
          const current = imageStateBySession.get(sessionID)?.inFlightByPath.get(imgCall.basePath)
          if (current && current.signature === imgCall.signature) {
            if (event?.status === "error" || Boolean(event?.error)) {
              imageStateBySession.get(sessionID)!.inFlightByPath.delete(imgCall.basePath)
            } else {
              const jobID = extractStartedImageJobID(event)
              if (jobID) current.jobID = jobID
            }
          }
        }

        if (!isDelegationTool(name)) return
        if (event?.status === "error" || Boolean(event?.error)) {
          const errStr =
            typeof event?.error === "string"
              ? event.error
              : event?.error && typeof event.error === "object"
                ? String(event.error.message ?? "")
                : ""
          if (/Spawn imbriqué refusé/i.test(errStr)) {
            subagentRefusedSessions.add(sessionID)
            primaryCache.set(sessionID, false)
            counters.delete(sessionID)
            logWarn("deadlock-breaker: subagent refused, exempting direct tools", `session=${sessionID}`)
            return
          }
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
        loopGuard.onPrompt(sessionID)
        imageStateBySession.get(sessionID)?.completedSignatures.clear()
        tier0BySession.get(sessionID)?.recentReadPaths.clear()
        if (!(await isPrimarySession(sessionID))) return
        resetCounters(sessionID, "new user prompt")
      } catch (error) {
        logWarn("prompt hook error (ignored)", errorMessage(error))
      }
    }

    if (typeof ctx?.on === "function") {
      try {
        ctx.on("tool.execute.before", beforeTool)
        ctx.on("tool.execute.after", afterTool)
        try { ctx.on("prompt", onPrompt) } catch { /* ignore */ }
        try { ctx.on("session.prompt", onPrompt) } catch { /* ignore */ }
      } catch (error) {
        clearState()
        throw error
      }
      return clearState
    }

    return Promise.allSettled([
      ctx.tool.hook("execute.before", beforeTool),
      ctx.tool.hook("execute.after", afterTool),
      ctx.session.hook("prompt", onPrompt),
    ]).then((results) => {
      const registrations: any[] = []
      const errors: unknown[] = []
      for (const r of results) {
        if (r.status === "fulfilled") registrations.push(r.value)
        else errors.push(r.reason)
      }
      const dispose = () => {
        clearState()
        for (const r of registrations) {
          try { if (typeof r?.dispose === "function") void r.dispose() } catch { /* ignore */ }
        }
      }
      if (errors.length > 0) { dispose(); throw errors[0] }
      return dispose
    })
  },
}
