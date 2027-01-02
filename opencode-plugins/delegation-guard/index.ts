// Delegation guard for OpenCode V2.
//
// Enforces the delegation rules of ~/.config/opencode/AGENTS.md on primary
// (top-level) sessions: the primary agent must orchestrate and delegate the
// work to the `subagent` tool instead of doing the work solo.
//
// - tool hook "execute.before" counts direct tool calls per session:
//     * delegation (subagent/task)                 -> always allowed (resets on execute.after if not errored)
//     * exempt (skill/question/todowrite/...)      -> always allowed, not counted
//     * recon (read/grep/glob/webfetch/websearch/codegraph*) -> counted vs maxRecon & maxTotal
//     * stateful (shell/edit/write/execute/...)    -> counted vs maxStateful & maxTotal
//     * unknown tools                              -> treated as stateful
// - tool hook "execute.after" resets counters after a delegation call succeeds
//   (never when blocked by another plugin or returning status="error").
// - session hook "prompt" resets the counters when a new user prompt arrives.
//
// Subagent sessions (parentID set) are never guarded.

import { existsSync, readFileSync, statSync } from "node:fs"
import { dirname, posix, resolve } from "node:path"
import {
  IMAGE_IN_FLIGHT_TTL_MS,
  collectImageBackgroundNotices,
  extractGenerateImageCall,
  extractStartedImageJobID,
} from "./image-dedup.ts"
import { createLoopGuard } from "./loop-guard.ts"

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
  "skill",
  "question",
  "todowrite",
  "todoread",
  "list",
  "orchestrator_capabilities",
  "task_status",
  "task_cancel",
  "t3_thread_read",
  "t3_thread_list",
  "t3_environment_read",
])
const T3_DELEGATION_RE = /(?:^|[_:])delegate_task$/i
const T3_EXEMPT_RE = /(?:^|[_:])(?:orchestrator_capabilities|task_status|task_cancel|t3_thread_read|t3_thread_list|t3_environment_read)$/i

function isDelegationTool(name: string): boolean {
  return DELEGATION_TOOLS.has(name) || T3_DELEGATION_RE.test(name)
}

function isExemptTool(name: string): boolean {
  return EXEMPT_TOOLS.has(name) || T3_EXEMPT_RE.test(name)
}
const RECON_TOOLS = new Set(["read", "grep", "glob", "webfetch", "websearch"])
const SHELL_TOOLS = new Set(["shell", "bash"])
const STATEFUL_TOOLS = new Set(["shell", "edit", "write", "execute", "apply_patch", "patch", "bash"])

const READONLY_SHELL_BINS = new Set([
  "uname",
  "uptime",
  "id",
  "whoami",
  "pwd",
  "ls",
  "stat",
  "cat",
  "head",
  "tail",
  "wc",
  "file",
  "which",
  "env",
  "printenv",
  "echo",
  "printf",
  "date",
  "df",
  "free",
  "lsblk",
  "findmnt",
  "lspci",
  "lsusb",
  "ps",
  "pgrep",
  "ss",
  "journalctl",
  "dmesg",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "bgrep",
  "awk",
  "sort",
  "uniq",
  "cut",
  "tr",
  "true",
  "false",
  "basename",
  "dirname",
  "realpath",
  "readlink",
  "whereis",
  "fd",
  "bfd",
  "jq",
  "bjq",
  "tree",
  "md5sum",
  "sha256sum",
  "du",
  "bdu",
])

const READONLY_SYSTEMCTL_SUBCMDS = new Set([
  "status",
  "is-active",
  "is-enabled",
  "is-failed",
  "list-units",
  "list-timers",
  "list-unit-files",
  "show",
  "cat",
])

const FIND_MUTATING_FLAGS = new Set([
  "-delete",
  "-exec",
  "-execdir",
  "-ok",
  "-okdir",
  "-fprint",
  "-fprint0",
  "-fprintf",
  "-fls",
])

const READONLY_ADB_SHELL_BINS = new Set([
  "getprop",
  "dumpsys",
  "uname",
  "id",
  "ls",
  "cat",
  "stat",
  "which",
  "whoami",
  "pwd",
])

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
  // Never alter if raw oldString already matches the file literally.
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
  if (firstIdx === -1) return false
  if (!input.replaceAll && content.lastIndexOf(strippedOld) !== firstIdx) return false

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

function isSafeReadOnlyFind(tokens: string[]): boolean {
  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i]
    if (FIND_MUTATING_FLAGS.has(t)) return false
  }
  return true
}

function isSafeReadOnlySystemctl(tokens: string[]): boolean {
  const sub = tokens.slice(1).find((t) => !t.startsWith("-"))
  return Boolean(sub && READONLY_SYSTEMCTL_SUBCMDS.has(sub))
}

function isSafeReadOnlyAdb(tokens: string[]): boolean {
  let i = 1
  while (i < tokens.length && tokens[i].startsWith("-")) {
    const flag = tokens[i]
    i++
    if ((flag === "-s" || flag === "-t" || flag === "-H" || flag === "-P") && i < tokens.length) {
      i++
    }
  }
  const sub = tokens[i]
  if (!sub) return false
  if (sub === "devices" || sub === "get-state" || sub === "get-serialno" || sub === "version") return true
  if (sub !== "shell") return false
  const rest = tokens.slice(i + 1)
  if (rest.length === 0) return false
  const joined = rest.join(" ")
  if (/[><;|&`]|\$\(/.test(joined)) return false
  const inner = rest.length === 1 ? tokenizeSimpleCommand(rest[0]) : rest
  if (inner.length === 0) return false
  if (READONLY_ADB_SHELL_BINS.has(inner[0])) return true
  if (inner[0] === "pm" && inner[1] === "list") return true
  if (inner[0] === "settings" && (inner[1] === "get" || inner[1] === "list")) return true
  return false
}

const READONLY_GIT_SUBCMDS = new Set([
  "status",
  "log",
  "diff",
  "branch",
  "show",
  "rev-parse",
  "describe",
  "ls-files",
  "blame",
])

function isReconTool(name: string) {
  return RECON_TOOLS.has(name) || name.includes("codegraph")
}

function shellCommandOf(event: any): string {
  const raw = event?.input?.command ?? event?.args?.command ?? event?.arguments?.command
  return typeof raw === "string" ? raw : ""
}

function splitShellSegments(cmd: string): string[] {
  const segments: string[] = []
  let cur = ""
  let quote: "'" | '"' | null = null
  let escaped = false
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (escaped) {
      cur += ch
      escaped = false
      continue
    }
    if (ch === "\\" && quote !== "'") {
      cur += ch
      escaped = true
      continue
    }
    if (quote) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      cur += ch
      continue
    }
    if (ch === ";" || ch === "\n") {
      if (cur.trim()) segments.push(cur.trim())
      cur = ""
      continue
    }
    if (ch === "|" || ch === "&") {
      if (cmd[i + 1] === ch) i++
      if (cur.trim()) segments.push(cur.trim())
      cur = ""
      continue
    }
    cur += ch
  }
  if (cur.trim()) segments.push(cur.trim())
  return segments
}

function tokenizeSimpleCommand(segment: string): string[] {
  const tokens: string[] = []
  let cur = ""
  let quote: "'" | '"' | null = null
  let escaped = false
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]
    if (escaped) {
      cur += ch
      escaped = false
      continue
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true
      continue
    }
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur)
        cur = ""
      }
      continue
    }
    cur += ch
  }
  if (cur) tokens.push(cur)
  return tokens
}

const WRAPPER_VALUE_FLAGS: Record<string, Set<string>> = {
  sudo: new Set(["-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--close-from", "--chdir", "--chroot", "--command-timeout", "--host", "--prompt", "--role", "--type", "--other-user"]),
  doas: new Set(["-u", "-C"]),
  env: new Set(["-u", "-C", "--unset", "--chdir"]),
  nice: new Set(["-n", "--adjustment"]),
  ionice: new Set(["-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"]),
  stdbuf: new Set(["-i", "-o", "-e", "--input", "--output", "--error"]),
  exec: new Set(["-a"]),
  time: new Set(["-f", "--format"]),
  timeout: new Set(["-s", "-k", "--signal", "--kill-after"]),
}

const WRAPPER_BINS = new Set([
  "command",
  "rtk",
  "sudo",
  "doas",
  "env",
  "nice",
  "ionice",
  "nohup",
  "setsid",
  "stdbuf",
  "exec",
  "time",
  "builtin",
  "timeout",
])

function isCommandQuery(tokens: string[]): boolean {
  if (tokens.length === 0) return false
  const bin = tokens[0].split("/").pop() || tokens[0]
  if (bin !== "command") return false
  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i]
    if (tok === "--") return false
    if (!tok.startsWith("-") || tok === "-") return false
    if (tok.startsWith("--")) continue
    const flags = tok.slice(1)
    if (flags.includes("v") || flags.includes("V")) return true
  }
  return false
}

function stripLeadingEnvAndWrappers(tokens: string[]): string[] {
  let i = 0
  while (i < tokens.length) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) {
      i++
      continue
    }
    const bin = tokens[i].split("/").pop() || tokens[i]
    if (!WRAPPER_BINS.has(bin)) break
    const startIdx = i
    i++
    const valueFlags = WRAPPER_VALUE_FLAGS[bin]
    if (bin === "command") {
      // `command -v foo` / `command -V foo` (incl. combined short flags like -pv/-pV) is a
      // query, not a wrapper: never unwrap it so read-only classification stays honest.
      if (isCommandQuery(tokens.slice(startIdx))) return tokens.slice(startIdx)
      while (i < tokens.length) {
        const tok = tokens[i]
        if (tok === "--") {
          i++
          break
        }
        if (tok === "-p" || tok === "-v" || tok === "-V") {
          i++
          continue
        }
        break
      }
      continue
    }
    if (bin === "rtk" || bin === "nohup" || bin === "builtin") {
      if (tokens[i] === "--") i++
      continue
    }
    while (i < tokens.length) {
      const tok = tokens[i]
      if (tok === "--") {
        i++
        break
      }
      if (!tok.startsWith("-") || tok === "-") break
      if (
        bin === "env" &&
        (tok === "-S" ||
          tok === "--split-string" ||
          tok.startsWith("--split-string=") ||
          (tok.startsWith("-S") && tok.length > 2))
      ) {
        return tokens.slice(startIdx)
      }
      if (
        bin === "time" &&
        (tok === "-o" ||
          tok === "--output" ||
          tok.startsWith("--output=") ||
          (tok.startsWith("-o") && tok.length > 2))
      ) {
        return tokens.slice(startIdx)
      }
      i++
      if (valueFlags && valueFlags.has(tok) && !tok.includes("=") && i < tokens.length) {
        i++
      }
    }
    if (bin === "timeout" && i < tokens.length && /^[0-9]+(\.[0-9]+)?[smhd]?$/.test(tokens[i])) {
      i++
    }
  }
  return tokens.slice(i)
}

function hasUnquotedRedirection(segment: string): boolean {
  let quote: "'" | '"' | null = null
  let escaped = false
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]
    if (escaped) {
      escaped = false
      continue
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true
      continue
    }
    if (quote) {
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === ">" || ch === "<") {
      // Allow harmless stderr-to-null or stderr-to-stdout redirections (2>/dev/null, 2>&1)
      if (ch === ">") {
        const tail = segment.slice(i)
        const prev = i > 0 ? segment[i - 1] : ""
        if (prev === "2" && (/^>\s*\/dev\/null\b/.test(tail) || /^>&1\b/.test(tail))) continue
      }
      return true
    }
    if (ch === "`") return true
    if (ch === "$" && segment[i + 1] === "(") return true
  }
  return false
}

export function detectUnboundedRootScan(cmd: string): string | null {
  if (!cmd) return null
  for (const seg of splitShellSegments(cmd)) {
    const tokens = stripLeadingEnvAndWrappers(tokenizeSimpleCommand(seg))
    if (tokens.length === 0) continue
    const bin = tokens[0].split("/").pop() || tokens[0]
    const args = tokens.slice(1)

    if (bin === "grep" || bin === "egrep" || bin === "fgrep") {
      let recursive = false
      let skipNext = false
      let hasExplicitPatternFlag = false
      const positionals: string[] = []
      const excludedDirs: string[] = []
      let seenDoubleDash = false
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (skipNext) {
          skipNext = false
          continue
        }
        if (a === "--") {
          seenDoubleDash = true
          continue
        }
        if (!seenDoubleDash && a.startsWith("-")) {
          if (a === "--recursive" || a === "--dereference-recursive" || /^-[^-]*[rR]/.test(a)) {
            recursive = true
          }
          if (a.startsWith("--exclude-dir=")) {
            excludedDirs.push(a.slice("--exclude-dir=".length))
          } else if (a === "--exclude-dir" && i + 1 < args.length) {
            excludedDirs.push(args[++i])
          } else if (/^-[^-]*[ef]$/.test(a) || a === "--file" || a === "--regexp") {
            hasExplicitPatternFlag = true
            skipNext = true
          } else if (/^-[mABC]$/.test(a)) {
            skipNext = true
          }
          continue
        }
        positionals.push(a)
      }
      const pathArgs = hasExplicitPatternFlag ? positionals : positionals.slice(1)
      if (recursive && pathArgs.includes("/")) {
        const ex = excludedDirs.join(" ").toLowerCase()
        const prunesVirtual = ex.includes("proc") && ex.includes("sys") && ex.includes("dev")
        if (!prunesVirtual) {
          return (
            `[delegation-guard] Scan récursif non borné sur \`/\` interdit (\`${bin}\` sur \`/\` parcourt \`/proc\`, \`/sys\`, \`/dev\` → risque OOM/blocage). ` +
            `Cible des dossiers précis (\`/etc\`, \`/boot\`, \`/var/log\`, \`/usr/lib\`, etc.) ou exclus \`proc\`, \`sys\` et \`dev\` via \`--exclude-dir\`.`
          )
        }
      }
    } else if (bin === "rg" || bin === "bgrep") {
      let skipNext = false
      let hasExplicitPatternFlag = false
      let seenDoubleDash = false
      const positionals: string[] = []
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (skipNext) {
          skipNext = false
          continue
        }
        if (a === "--") {
          seenDoubleDash = true
          continue
        }
        if (!seenDoubleDash && a.startsWith("-")) {
          if (/^-[^-]*[ef]$/.test(a) || a === "--regexp" || a === "--file") {
            hasExplicitPatternFlag = true
            skipNext = true
          } else if (/^-[gmutABC]$/.test(a) || a === "--glob" || a === "--type") {
            skipNext = true
          }
          continue
        }
        positionals.push(a)
      }
      const pathArgs = hasExplicitPatternFlag ? positionals : positionals.slice(1)
      if (pathArgs.includes("/")) {
        return (
          `[delegation-guard] Scan récursif non borné sur \`/\` interdit (\`${bin}\` sur \`/\`). ` +
          `Cible des dossiers précis (\`/etc\`, \`/boot\`, \`/var/log\`, \`/usr/lib\`, etc.).`
        )
      }
    } else if (bin === "find" || bin === "bfd") {
      const paths: string[] = []
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (a === "-H" || a === "-L" || a === "-P") continue
        if (a.startsWith("-") || a === "!" || a === "(" || a === ")") break
        paths.push(a)
      }
      const isRootScanPath = (raw: string): boolean => {
        if (!raw) return false
        const norm = posix.normalize(raw)
        if (norm === "/" || norm === "/.") return true
        if (norm === "." && process.cwd() === "/") return true
        return false
      }
      if (paths.some(isRootScanPath)) {
        const hasXdev = args.includes("-xdev") || args.includes("-mount")
        const maxDepthIdx = args.indexOf("-maxdepth")
        const isShallow = maxDepthIdx >= 0 && Number(args[maxDepthIdx + 1]) <= 1
        const low = seg.toLowerCase()
        const prunesVirtual = low.includes("/proc") && low.includes("/sys") && low.includes("-prune")
        if (!hasXdev && !isShallow && !prunesVirtual) {
          return (
            `[delegation-guard] Scan non borné \`${bin} /\` interdit (parcourt \`/proc\`, \`/sys\`, \`/dev\`). ` +
            `Cible des dossiers précis (\`/etc\`, \`/boot\`, \`/var/log\`, etc.) ou ajoute \`-xdev\` / \`-path /proc -prune -o -path /sys -prune -o -path /dev -prune\`.`
          )
        }
      }
    }
  }
  return null
}

export function detectOpenCodeSecretScrape(cmd: string): string | null {
  if (!cmd) return null
  const targetsOpenCodeDb =
    /(?:^|[\s'"=(/])(?:~|\/home\/[^/\s'"]+|\$HOME)?\/?\.local\/share\/opencode\/opencode\.db\b/.test(cmd) ||
    /\bsqlite3\b[^\n;|&]*\bopencode\.db\b/.test(cmd) ||
    /sqlite3\.connect\([^\n)]*opencode\.db/.test(cmd) ||
    (/\bopencode\.db\b/.test(cmd) &&
      /\b(credential|env_secret|session_part|session_message|session_v2|\.tables|\.schema|SELECT\b)/i.test(cmd))
  const targetsServiceJson =
    /(?:~|\/home\/[^/\s'"]+|\$HOME)\/\.(?:config|local\/share)\/opencode\/service\.json\b/.test(cmd) ||
    /\.(?:config|local\/share)\/opencode\/service\.json\b/.test(cmd)
  if (targetsOpenCodeDb || targetsServiceJson) {
    return (
      `[delegation-guard] Accès direct à \`opencode.db\` ou \`service.json\` interdit (sécurité credentials/transcripts). ` +
      `N'extrais jamais de mots de passe/tokens depuis les fichiers internes d'OpenCode : ` +
      `si une action requiert \`sudo\` ou un contexte d'une autre session, demande à l'utilisateur via \`question\` ou réutilise la session enfant en follow-up.`
    )
  }
  return null
}

export function isOpenCodeSessionControl(cmd: string): boolean {
  if (!cmd) return false
  const segs = splitShellSegments(cmd)
  if (segs.length === 0) return false
  let hasSessionApiCurl = false
  for (const seg of segs) {
    if (hasUnquotedRedirection(seg)) return false
    const tokens = stripLeadingEnvAndWrappers(tokenizeSimpleCommand(seg))
    if (tokens.length === 0) continue
    const bin = tokens[0].split("/").pop() || tokens[0]
    if (bin === "curl") {
      if (
        /https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/api\/(?:experimental\/)?session\/[A-Za-z0-9_-]+\/(?:interrupt|abort|status)\b/.test(
          seg,
        )
      ) {
        hasSessionApiCurl = true
        continue
      }
      return false
    }
    if (bin === "head" || bin === "tail" || bin === "grep" || bin === "echo" || bin === "printf") {
      continue
    }
    return false
  }
  return hasSessionApiCurl
}

const SED_ADDR_ATOM = String.raw`(?:[0-9]+|\$|~[0-9]+|\+[0-9]+|/(?:\\.|[^/\\])*/[IM]*)`
const SED_ADDRESS = String.raw`(?:${SED_ADDR_ATOM}(?:,${SED_ADDR_ATOM})?)?!?`
const SED_PREFIX_RE = new RegExp(String.raw`^\s*(?:\d+|\$|~[0-9]+|\+[0-9]+)?(?:,(?:\d+|\$|~[0-9]+|\+[0-9]+))?$`)
const SED_ADDRESS_STRIP_RE = new RegExp(String.raw`^\s*(?:${SED_ADDRESS}\s*)?`)
const SED_ADDRESS_FULL_RE = new RegExp(String.raw`^\s*(?:${SED_ADDRESS}\s*)?$`)
const SED_SIMPLE_COMMAND_RE = /^(?:p|P|q|Q|d|D|=|n|N|l|g|G|h|H|x|z)(?:\s+[0-9]+)?$/

function sedSubstituteFlags(clause: string): string | null {
  // clause starts with 's' (possibly after an address)
  let i = 1
  while (i < clause.length && /\s/.test(clause[i])) i++
  if (i >= clause.length) return null
  const delim = clause[i++]
  if (delim === "\\" || /\s/.test(delim)) return null
  let parts = 0
  let escaped = false
  for (; i < clause.length; i++) {
    const ch = clause[i]
    if (escaped) {
      escaped = false
      continue
    }
    if (ch === "\\") {
      escaped = true
      continue
    }
    if (ch === delim) {
      parts++
      if (parts === 2) return clause.slice(i + 1)
    }
  }
  return null
}

function splitSedClauses(script: string): string[] {
  const clauses: string[] = []
  let cur = ""
  let subDelim: string | null = null
  let subFields = 0
  let inAddrRegex = false
  let escaped = false
  for (let i = 0; i < script.length; i++) {
    const ch = script[i]
    if (ch === "\\" && !escaped) {
      cur += ch
      escaped = true
      continue
    }
    if (escaped) {
      escaped = false
      if (ch === "\n") {
        // escaped newline is a sed line continuation
        continue
      }
      cur += ch
      continue
    }
    if (subDelim !== null) {
      cur += ch
      if (ch === subDelim) {
        subFields++
        if (subFields >= 2) subDelim = null
      }
      continue
    }
    if (inAddrRegex) {
      cur += ch
      if (ch === "/") inAddrRegex = false
      continue
    }
    if (ch === "\n" || ch === ";") {
      if (cur.trim()) clauses.push(cur.trim())
      cur = ""
      inAddrRegex = false
      continue
    }
    cur += ch
    if (ch === "/" && SED_PREFIX_RE.test(cur.slice(0, -1))) {
      inAddrRegex = true
      continue
    }
    if (ch === "s" && SED_ADDRESS_FULL_RE.test(cur.slice(0, -1))) {
      let j = i + 1
      while (j < script.length && /\s/.test(script[j])) j++
      if (j < script.length && script[j] !== "\\" && !/\s/.test(script[j])) {
        cur += script.slice(i + 1, j + 1)
        subDelim = script[j]
        subFields = 0
        i = j
      }
    }
  }
  if (cur.trim()) clauses.push(cur.trim())
  return clauses
}

function isSafeReadOnlySedClause(clause: string): boolean {
  const trimmed = clause.trim()
  if (!trimmed || trimmed.startsWith("#")) return true
  const rest = trimmed.replace(SED_ADDRESS_STRIP_RE, "")
  if (!rest) return false
  if (rest.startsWith("s")) {
    const flags = sedSubstituteFlags(rest)
    if (flags === null) return false
    return !/[wWe]/.test(flags)
  }
  return SED_SIMPLE_COMMAND_RE.test(rest)
}

function isSafeReadOnlySed(tokens: string[]): boolean {
  const args = tokens.slice(1)
  let quiet = false
  let endOfOpts = false
  const scripts: string[] = []
  let hasPositional = false
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (!endOfOpts && a === "--") {
      endOfOpts = true
      continue
    }
    if (!endOfOpts && a.startsWith("--")) {
      if (a === "--quiet" || a === "--silent") {
        quiet = true
        continue
      }
      if (
        a === "--in-place" ||
        a.startsWith("--in-place=") ||
        a === "--file" ||
        a.startsWith("--file=")
      ) {
        return false
      }
      if (a === "--expression") {
        if (i + 1 >= args.length) return false
        scripts.push(args[++i])
        continue
      }
      if (a.startsWith("--expression=")) {
        scripts.push(a.slice("--expression=".length))
        continue
      }
      if (
        a === "--posix" ||
        a === "--regexp-extended" ||
        a === "--separate" ||
        a === "--unbuffered" ||
        a === "--sandbox" ||
        a === "--debug" ||
        a === "--follow-symlinks" ||
        /^--line-length=[0-9]+$/.test(a)
      ) {
        continue
      }
      return false
    }
    if (!endOfOpts && a.startsWith("-") && a !== "-") {
      const flags = a.slice(1)
      const eIdx = flags.indexOf("e")
      if (eIdx >= 0) {
        const prefix = flags.slice(0, eIdx)
        if (!/^[nErsuz]*$/.test(prefix)) return false
        if (prefix.includes("n")) quiet = true
        const attached = flags.slice(eIdx + 1)
        if (attached) {
          scripts.push(attached)
        } else {
          if (i + 1 >= args.length) return false
          scripts.push(args[++i])
        }
        continue
      }
      if (!/^[nErsuz]*$/.test(flags)) return false
      if (flags.includes("n")) quiet = true
      continue
    }
    if (scripts.length === 0 && !hasPositional) {
      scripts.push(a)
      hasPositional = true
    }
  }
  if (!quiet || scripts.length === 0) return false
  for (const script of scripts) {
    for (const clause of splitSedClauses(script)) {
      if (!isSafeReadOnlySedClause(clause)) return false
    }
  }
  return true
}

export function isReadOnlyShellCommand(cmd: string): boolean {
  if (!cmd.trim()) return false
  const segs = splitShellSegments(cmd)
  if (segs.length === 0) return false
  for (const seg of segs) {
    if (hasUnquotedRedirection(seg)) return false
    const tokens = stripLeadingEnvAndWrappers(tokenizeSimpleCommand(seg))
    if (tokens.length === 0) continue
    const bin = tokens[0].split("/").pop() || tokens[0]
    if (bin === "env") {
      const hasSplit = tokens
        .slice(1)
        .some((t) => t === "-S" || t === "--split-string" || t.startsWith("--split-string=") || (t.startsWith("-S") && t.length > 2))
      if (hasSplit) return false
      continue
    }
    if (READONLY_SHELL_BINS.has(bin)) continue
    if (bin === "command" && isCommandQuery(tokens)) continue
    if (bin === "git") {
      const sub = tokens.slice(1).find((t) => !t.startsWith("-"))
      if (sub && READONLY_GIT_SUBCMDS.has(sub)) continue
      if (sub === "worktree" && tokens.includes("list")) continue
      return false
    }
    if (bin === "pacman") {
      const flags = tokens.slice(1).filter((t) => t.startsWith("-"))
      if (flags.length > 0 && flags.every((f) => /^-[Qq][a-zA-Z]*$/.test(f))) continue
      return false
    }
    if (bin === "sed") {
      if (!isSafeReadOnlySed(tokens)) return false
      continue
    }
    if (bin === "find") {
      if (!isSafeReadOnlyFind(tokens)) return false
      continue
    }
    if (bin === "systemctl") {
      if (!isSafeReadOnlySystemctl(tokens)) return false
      continue
    }
    if (bin === "adb") {
      if (!isSafeReadOnlyAdb(tokens)) return false
      continue
    }
    return false
  }
  return true
}

function logInfo(...args: any[]) {
  console.log(LOG_PREFIX, ...args)
}

function logWarn(...args: any[]) {
  console.warn(LOG_PREFIX, ...args)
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
    if (!ctx.session && ctx?.client?.session) ctx.session = ctx.client.session

    const maxStateful = positiveInt(options.maxStateful, DEFAULT_MAX_STATEFUL)
    const maxRecon = positiveInt(options.maxRecon, DEFAULT_MAX_RECON)
    const maxTotal = positiveInt(options.maxTotal, DEFAULT_MAX_TOTAL)

    logInfo("loaded", `maxStateful=${maxStateful}`, `maxRecon=${maxRecon}`, `maxTotal=${maxTotal}`)

    // sessionID -> { stateful, recon } counters for the current delegation cycle.
    const counters = new Map<string, { stateful: number; recon: number }>()
    // sessionID -> true (primary) / false (subagent). parentID is immutable.
    const primaryCache = new Map<string, boolean>()
    const ownedSharedPrimaryKeys = new Set<string>()
    // Deadlock breaker: if subagent-model-guard rejects spawning for a session
    // ("Spawn imbriqué refusé"), never trap that session by blocking direct tools.
    const subagentRefusedSessions = new Set<string>()
    const loopGuard = createLoopGuard(options.loopGuard)
    type Tier0SessionState = {
      recentReadPaths: Set<string>
      analyzedPaths: Map<string, number>
      lastAnalyzeAllAt: number
      lastCodegraphAt: number
      lastDiffReviewAt: number
      lastNudgeAt: Map<string, number>
    }
    const tier0BySession = new Map<string, Tier0SessionState>()
    // sessionID -> generate_image in-flight jobs & completed verbatim signatures.
    type InFlightImageJob = { startedAt: number; signature: string; jobID: string }
    type SessionImageState = {
      inFlightByPath: Map<string, InFlightImageJob>
      completedSignatures: Map<string, { basePath: string; completedAt: number }>
    }
    const imageStateBySession = new Map<string, SessionImageState>()

    function getImageState(sessionID: string): SessionImageState {
      let st = imageStateBySession.get(sessionID)
      if (st) {
        imageStateBySession.delete(sessionID)
        imageStateBySession.set(sessionID, st)
        return st
      }
      if (imageStateBySession.size >= MAX_TRACKED_SESSIONS) {
        const oldest = imageStateBySession.keys().next().value as string | undefined
        if (oldest !== undefined) imageStateBySession.delete(oldest)
      }
      st = { inFlightByPath: new Map(), completedSignatures: new Map() }
      imageStateBySession.set(sessionID, st)
      return st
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
          // Best-effort reconciliation; TTL still bounds stale in-flight entries.
        }
      }

      for (const [basePath, job] of Array.from(st.inFlightByPath.entries())) {
        const match = notices.find((n) => {
          if (job.jobID && n.jobID) return n.jobID === job.jobID
          if (basePath !== "__default__" && n.basePath === basePath) {
            return n.createdAt === 0 || n.createdAt >= job.startedAt - 1000
          }
          return false
        })
        if (match) {
          st.inFlightByPath.delete(basePath)
          if (match.state === "completed") {
            st.completedSignatures.set(job.signature, { basePath, completedAt: now })
          }
          continue
        }
        if (now - job.startedAt >= IMAGE_IN_FLIGHT_TTL_MS) {
          st.inFlightByPath.delete(basePath)
        }
      }
    }

    function getCounters(sessionID: string) {
      let entry = counters.get(sessionID)
      if (entry) {
        counters.delete(sessionID)
        counters.set(sessionID, entry)
        return entry
      }
      if (counters.size >= MAX_TRACKED_SESSIONS) {
        const oldest = counters.keys().next().value as string | undefined
        if (oldest !== undefined) counters.delete(oldest)
      }
      entry = { stateful: 0, recon: 0 }
      counters.set(sessionID, entry)
      return entry
    }

    function resetCounters(sessionID: string, reason: string) {
      const t0 = tier0BySession.get(sessionID)
      if (t0) t0.recentReadPaths.clear()
      const entry = counters.get(sessionID)
      if (!entry || (entry.stateful === 0 && entry.recon === 0)) return
      counters.set(sessionID, { stateful: 0, recon: 0 })
      logInfo("reset", `session=${sessionID}`, reason, `(was stateful=${entry.stateful} recon=${entry.recon})`)
    }

    function getTier0State(sessionID: string): Tier0SessionState {
      let st = tier0BySession.get(sessionID)
      if (st) {
        tier0BySession.delete(sessionID)
        tier0BySession.set(sessionID, st)
        return st
      }
      if (tier0BySession.size >= MAX_TRACKED_SESSIONS) {
        const oldest = tier0BySession.keys().next().value as string | undefined
        if (oldest !== undefined) tier0BySession.delete(oldest)
      }
      st = {
        recentReadPaths: new Set(),
        analyzedPaths: new Map(),
        lastAnalyzeAllAt: 0,
        lastCodegraphAt: 0,
        lastDiffReviewAt: 0,
        lastNudgeAt: new Map(),
      }
      tier0BySession.set(sessionID, st)
      return st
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
        if (!content) return { lines: 0, bytes: st.size }
        let lines = 1
        let idx = -1
        while ((idx = content.indexOf("\n", idx + 1)) !== -1) {
          lines += 1
          if (lines >= lineCap) break
        }
        return { lines, bytes: st.size }
      } catch {
        return null
      }
    }

    function countTextLines(text: string, cap = TIER0_DIFF_LARGE_LINES + 1): number {
      if (!text) return 0
      let lines = 1
      let idx = -1
      while ((idx = text.indexOf("\n", idx + 1)) !== -1) {
        lines += 1
        if (lines >= cap) break
      }
      return lines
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
        if (existsSync(resolve(cur, ".codegraph", "codegraph.db")) || existsSync(resolve(cur, ".codegraph"))) {
          return cur
        }
        const parent = dirname(cur)
        if (!parent || parent === cur) break
        cur = parent
      }
      return null
    }

    function isPathAnalyzed(st: Tier0SessionState, normPath: string, now: number): boolean {
      if (st.lastAnalyzeAllAt > 0 && now - st.lastAnalyzeAllAt <= TIER0_ANALYZE_TTL_MS) return true
      if (!normPath) return false
      const ts = st.analyzedPaths.get(normPath)
      if (ts === undefined) return false
      if (now - ts > TIER0_ANALYZE_TTL_MS) {
        st.analyzedPaths.delete(normPath)
        return false
      }
      return true
    }

    function shouldEmitTier0Nudge(st: Tier0SessionState, kind: string, now: number): boolean {
      const prev = st.lastNudgeAt.get(kind) ?? 0
      if (prev > 0 && now - prev < TIER0_NUDGE_WINDOW_MS) return false
      st.lastNudgeAt.set(kind, now)
      return true
    }

    function appendTier0Reminder(event: any, reminder: string) {
      if (typeof event?.output === "string") {
        if (!event.output.includes(reminder)) {
          event.output = event.output ? `${event.output}\n\n${reminder}` : reminder
        }
      } else if (event?.result && typeof event.result.output === "string") {
        if (!event.result.output.includes(reminder)) {
          event.result.output = event.result.output ? `${event.result.output}\n\n${reminder}` : reminder
        }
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
          if (/\banalyze\b/.test(cmd)) {
            st.lastAnalyzeAllAt = now
            st.recentReadPaths.clear()
            return
          }
          if (/\b(?:review|ask)\b/.test(cmd) && /--diff/.test(cmd)) {
            st.lastDiffReviewAt = now
            return
          }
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
        const outStr = typeof event?.output === "string" ? event.output : typeof event?.result?.output === "string" ? event.result.output : ""
        const outLines = outStr ? countTextLines(outStr, TIER0_READ_LARGE_LINES + 1) : 0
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
          const reason = isLarge ? "large-read" : `distinct-reads=${st.recentReadPaths.size}`
          const reminder =
            `[delegation-guard] Tier 0 ($0 quota) : pour les lectures >200L ou multi-fichiers (≥3 fichiers), ` +
            `passe d'abord par \`~/.local/bin/free-router analyze -i "<question>" <fichiers...>\` ` +
            `(ou MCP \`free_analyze_files\`) avant de lire des tranches ciblées.`
          logInfo("tier0-nudge", `session=${sessionID}`, reason)
          appendTier0Reminder(event, reminder)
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
          const reminder =
            `[delegation-guard] CodeGraph disponible (\`.codegraph/\`) : lance \`codegraph explore "<requête>"\` ` +
            `(ou MCP \`codegraph_explore\`) avant \`grep\`/\`rg\`/\`read\`.`
          logInfo("tier0-nudge", `session=${sessionID}`, "codegraph-before-grep")
          appendTier0Reminder(event, reminder)
        }
        return
      }

      if (
        SHELL_TOOLS.has(name) &&
        /\bgit\s+(?:-\S+\s+)*diff\b/.test(cmd) &&
        !/--(?:stat|numstat|shortstat|name-only|name-status|quiet|check)\b/.test(cmd)
      ) {
        const outStr = typeof event?.output === "string" ? event.output : typeof event?.result?.output === "string" ? event.result.output : ""
        if (
          countTextLines(outStr, TIER0_DIFF_LARGE_LINES + 1) > TIER0_DIFF_LARGE_LINES &&
          now - st.lastDiffReviewAt > TIER0_ANALYZE_TTL_MS &&
          shouldEmitTier0Nudge(st, "large-diff-review", now)
        ) {
          const reminder =
            `[delegation-guard] Diff >150L détecté : délègue la première passe de revue à \`~/.local/bin/free-router review --diff\` ` +
            `(ou \`free-router ask --diff\`, $0 quota).`
          logInfo("tier0-nudge", `session=${sessionID}`, "large-diff-review")
          appendTier0Reminder(event, reminder)
        }
      }
    }

    // Returns true for top-level (primary) sessions, false for subagent
    // sessions. Fails open (returns false = do not block) when the lookup
    // errors so subagent sessions are never falsely blocked.
    const primaryInFlight = new Map<string, Promise<boolean>>()

    async function isPrimarySession(sessionID: string): Promise<boolean> {
      if (subagentRefusedSessions.has(sessionID)) return false
      const cached = primaryCache.get(sessionID)
      if (cached !== undefined) {
        primaryCache.delete(sessionID)
        primaryCache.set(sessionID, cached)
        return cached
      }
      const shared = getSharedPrimaryCache().get(sessionID)
      if (shared !== undefined) {
        primaryCache.set(sessionID, shared.primary)
        return shared.primary
      }
      const existing = primaryInFlight.get(sessionID)
      if (existing) return existing
      const lookup = (async (): Promise<boolean> => {
        try {
          const res = await ctx.session.get({ sessionID })
          const session = unwrapData(res)
          if (!session || typeof session !== "object") {
            logWarn("session lookup returned no session (fail-open: skip guard)", `session=${sessionID}`)
            return false
          }
          const parentID = typeof session.parentID === "string" ? session.parentID : ""
          const primary = !parentID
          if (primaryCache.size >= MAX_TRACKED_SESSIONS) {
            const oldest = primaryCache.keys().next().value as string | undefined
            if (oldest !== undefined) primaryCache.delete(oldest)
          }
          primaryCache.set(sessionID, primary)
          const sharedMap = getSharedPrimaryCache()
          if (sharedMap.size >= MAX_TRACKED_SESSIONS) {
            const oldest = sharedMap.keys().next().value as string | undefined
            if (oldest !== undefined) sharedMap.delete(oldest)
          }
          sharedMap.set(sessionID, { primary, parentID })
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

      // Shell safety guards apply to ALL sessions (primary AND subagents):
      // prevent runaway root-FS scans (`grep -rl /`, unpruned `find /`) and
      // scraping of OpenCode's internal DB / service credentials.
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

      // Deduplicate async generate_image calls across ALL sessions (primary AND
      // subagents): prevent concurrent duplicate launches for the same output
      // path while a job is still running, and prevent verbatim replay loops
      // of an already-completed call.
      const imgCall = extractGenerateImageCall(name, event?.input)
      if (imgCall) {
        const imgSessionID = sessionIDOf(event)
        if (imgSessionID) {
          const st = getImageState(imgSessionID)
          const now = Date.now()
          await reconcileInFlightImageJobs(imgSessionID, st, now)

          const inFlight = st.inFlightByPath.get(imgCall.basePath)
          if (inFlight) {
            const jobSuffix = inFlight.jobID ? ` (${inFlight.jobID})` : ""
            logWarn("blocked-duplicate-image-inflight", `session=${imgSessionID}`, `path=${imgCall.basePath}`)
            throw new Error(
              `[delegation-guard] Une génération d'image pour "${imgCall.basePath}" est déjà en cours en arrière-plan${jobSuffix}. ` +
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

          st.inFlightByPath.set(imgCall.basePath, {
            startedAt: now,
            signature: imgCall.signature,
            jobID: "",
          })
        }
      }

      if (name === "edit" && sanitizeEditLineNumberPrefixes(event)) {
        logInfo("sanitized-edit-line-numbers", `session=${sessionIDOf(event) || "?"}`)
      }

      // Behavioral loop-breaker applies to ALL sessions (primary, subagents, AND headless workers).
      loopGuard.beforeTool(event)

      // Headless bounded worker invocations (e.g. free-router agent) must edit directly
      // without being forced into nested subagent delegation.
      if (process.env.OPENCODE_HEADLESS_WORKER === "1") return

      const sessionID = sessionIDOf(event)

      if (!sessionID) return
      if (isDelegationTool(name)) {
        // Delegation is always allowed; counters reset in execute.after only
        // once the call actually succeeds (not rejected by another plugin).
        return
      }
      if (isExemptTool(name)) return
      if (!(await isPrimarySession(sessionID))) return

      if (SHELL_TOOLS.has(name)) {
        const cmd = shellCommandOf(event)
        if (isOpenCodeSessionControl(cmd)) {
          logInfo("exempt-session-control", `session=${sessionID}`, `tool=${name}`)
          return
        }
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
        const reason = used >= limit ? `${kind}=${used}/${limit}` : `total=${total}/${maxTotal}`
        logInfo("blocked", `session=${sessionID}`, `tool=${name || "(unknown)"}`, reason)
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
          const st = imageStateBySession.get(sessionID)
          if (st) {
            const current = st.inFlightByPath.get(imgCall.basePath)
            if (current && current.signature === imgCall.signature) {
              if (event?.status === "error" || Boolean(event?.error)) {
                st.inFlightByPath.delete(imgCall.basePath)
              } else {
                const jobID = extractStartedImageJobID(event)
                if (jobID) current.jobID = jobID
              }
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
        const imgSt = imageStateBySession.get(sessionID)
        if (imgSt) imgSt.completedSignatures.clear()
        const t0 = tier0BySession.get(sessionID)
        if (t0) t0.recentReadPaths.clear()
        if (!(await isPrimarySession(sessionID))) return
        resetCounters(sessionID, "new user prompt")
      } catch (error) {
        // Never throw from the prompt hook.
        logWarn("prompt hook error (ignored)", errorMessage(error))
      }
    }

    // Support T3 Code / event-emitter style contexts that register handlers via
    // `ctx.on(eventName, handler)` instead of `ctx.tool.hook`/`ctx.session.hook`.
    if (typeof ctx?.on === "function") {
      const clearState = () => {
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
        counters.clear()
        primaryCache.clear()
        const sharedMap = getSharedPrimaryCache()
        for (const sid of ownedSharedPrimaryKeys) sharedMap.delete(sid)
        ownedSharedPrimaryKeys.clear()
        subagentRefusedSessions.clear()
        imageStateBySession.clear()
        tier0BySession.clear()
        loopGuard.clear()
        for (const r of registrations) {
          try {
            if (typeof r?.dispose === "function") void r.dispose()
          } catch {
            /* ignore */
          }
        }
      }
      if (errors.length > 0) {
        dispose()
        throw errors[0]
      }
      return dispose
    })
  },
}
