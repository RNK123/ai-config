// Pure shell-safety classification helpers for delegation-guard.
// Enforces opencode-shell-safety and delegation-guard-wrappers invariants.

import { posix } from "node:path"

const READONLY_SHELL_BINS = new Set([
  "uname", "uptime", "id", "whoami", "pwd", "ls", "stat", "cat", "head", "tail", "wc",
  "file", "which", "env", "printenv", "echo", "printf", "date", "df", "free", "lsblk",
  "findmnt", "lspci", "lsusb", "ps", "pgrep", "ss", "journalctl", "dmesg", "grep", "egrep",
  "fgrep", "rg", "bgrep", "awk", "sort", "uniq", "cut", "tr", "true", "false", "basename",
  "dirname", "realpath", "readlink", "whereis", "fd", "bfd", "jq", "bjq", "tree", "md5sum",
  "sha256sum", "du", "bdu",
])

const READONLY_SYSTEMCTL_SUBCMDS = new Set([
  "status", "is-active", "is-enabled", "is-failed", "list-units", "list-timers",
  "list-unit-files", "show", "cat",
])

const FIND_MUTATING_FLAGS = new Set([
  "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
])

const READONLY_ADB_SHELL_BINS = new Set([
  "getprop", "dumpsys", "uname", "id", "ls", "cat", "stat", "which", "whoami", "pwd",
])

const READONLY_GIT_SUBCMDS = new Set([
  "status", "log", "diff", "branch", "show", "rev-parse", "describe", "ls-files", "blame",
])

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
  "command", "rtk", "sudo", "doas", "env", "nice", "ionice",
  "nohup", "setsid", "stdbuf", "exec", "time", "builtin", "timeout",
])

const UNTRUSTED_WRAPPER_FLAGS: Record<string, { short: string; long: string }> = {
  env: { short: "-S", long: "--split-string" },
  time: { short: "-o", long: "--output" },
}

const binName = (tok: string) => tok.split("/").pop() || tok

function isUntrustedFlag(bin: string, tok: string): boolean {
  const spec = UNTRUSTED_WRAPPER_FLAGS[bin]
  if (!spec) return false
  return tok === spec.short || tok === spec.long || tok.startsWith(`${spec.long}=`) || (tok.startsWith(spec.short) && tok.length > 2)
}

export function shellCommandOf(event: any): string {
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
    if (escaped) { cur += ch; escaped = false; continue }
    if (ch === "\\" && quote !== "'") { cur += ch; escaped = true; continue }
    if (quote) { cur += ch; if (ch === quote) quote = null; continue }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue }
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
    if (escaped) { cur += ch; escaped = false; continue }
    if (ch === "\\" && quote !== "'") { cur += ch; escaped = true; continue }
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue }
    if (ch === "'" || ch === '"') { quote = ch; continue }
    if (/\s/.test(ch)) {
      if (cur) { tokens.push(cur); cur = "" }
      continue
    }
    cur += ch
  }
  if (cur) tokens.push(cur)
  return tokens
}

function isCommandQuery(tokens: string[]): boolean {
  if (tokens.length === 0 || binName(tokens[0]) !== "command") return false
  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i]
    if (tok === "--" || !tok.startsWith("-") || tok === "-") return false
    if (tok.startsWith("--")) continue
    if (tok.slice(1).includes("v") || tok.slice(1).includes("V")) return true
  }
  return false
}

function stripLeadingEnvAndWrappers(tokens: string[]): string[] {
  let i = 0
  while (i < tokens.length) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) { i++; continue }
    const bin = binName(tokens[i])
    if (!WRAPPER_BINS.has(bin)) break
    const startIdx = i++
    const valueFlags = WRAPPER_VALUE_FLAGS[bin]
    if (bin === "command") {
      // `command -v/-V` is a query, not a wrapper: keep it intact.
      if (isCommandQuery(tokens.slice(startIdx))) return tokens.slice(startIdx)
      while (i < tokens.length) {
        const tok = tokens[i]
        if (tok === "--") { i++; break }
        if (tok === "-p" || tok === "-v" || tok === "-V") { i++; continue }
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
      if (tok === "--") { i++; break }
      if (!tok.startsWith("-") || tok === "-") break
      if (isUntrustedFlag(bin, tok)) return tokens.slice(startIdx)
      i++
      if (valueFlags?.has(tok) && !tok.includes("=") && i < tokens.length) i++
    }
    if (bin === "timeout" && i < tokens.length && /^[0-9]+(\.[0-9]+)?[smhd]?$/.test(tokens[i])) i++
  }
  return tokens.slice(i)
}

function hasUnquotedRedirection(segment: string): boolean {
  let quote: "'" | '"' | null = null
  let escaped = false
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]
    if (escaped) { escaped = false; continue }
    if (ch === "\\" && quote !== "'") { escaped = true; continue }
    if (quote) { if (ch === quote) quote = null; continue }
    if (ch === "'" || ch === '"') { quote = ch; continue }
    if (ch === ">" || ch === "<") {
      if (ch === ">") {
        const tail = segment.slice(i)
        const prev = i > 0 ? segment[i - 1] : ""
        if (prev === "2" && (/^>\s*\/dev\/null\b/.test(tail) || /^>&1\b/.test(tail))) continue
      }
      return true
    }
    if (ch === "`" || (ch === "$" && segment[i + 1] === "(")) return true
  }
  return false
}

function parseSearchArgs(
  args: string[],
  valueFlags: RegExp,
  longValueFlags: Set<string>,
  onFlag?: (a: string, i: number) => number | void,
): { positionals: string[]; hasExplicitPatternFlag: boolean } {
  const positionals: string[] = []
  let hasExplicitPatternFlag = false
  let seenDoubleDash = false
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (seenDoubleDash || !a.startsWith("-")) { positionals.push(a); continue }
    if (a === "--") { seenDoubleDash = true; continue }
    const nextIdx = onFlag?.(a, i)
    if (typeof nextIdx === "number") { i = nextIdx; continue }
    if (/^-[^-]*[ef]$/.test(a) || a === "--file" || a === "--regexp") {
      hasExplicitPatternFlag = true
      i++
      continue
    }
    if (valueFlags.test(a) || longValueFlags.has(a)) i++
  }
  return { positionals, hasExplicitPatternFlag }
}

export function detectUnboundedRootScan(cmd: string): string | null {
  if (!cmd) return null
  for (const seg of splitShellSegments(cmd)) {
    const tokens = stripLeadingEnvAndWrappers(tokenizeSimpleCommand(seg))
    if (tokens.length === 0) continue
    const bin = binName(tokens[0])
    const args = tokens.slice(1)

    if (bin === "grep" || bin === "egrep" || bin === "fgrep") {
      let recursive = false
      const excludedDirs: string[] = []
      const { positionals, hasExplicitPatternFlag } = parseSearchArgs(
        args,
        /^-[mABC]$/,
        new Set(),
        (a, i) => {
          if (a === "--recursive" || a === "--dereference-recursive" || /^-[^-]*[rR]/.test(a)) recursive = true
          if (a.startsWith("--exclude-dir=")) { excludedDirs.push(a.slice(14)); return i }
          if (a === "--exclude-dir" && i + 1 < args.length) { excludedDirs.push(args[i + 1]); return i + 1 }
        },
      )
      const pathArgs = hasExplicitPatternFlag ? positionals : positionals.slice(1)
      if (recursive && pathArgs.includes("/")) {
        const ex = excludedDirs.join(" ").toLowerCase()
        if (!(ex.includes("proc") && ex.includes("sys") && ex.includes("dev"))) {
          return (
            `[delegation-guard] Scan récursif non borné sur \`/\` interdit (\`${bin}\` sur \`/\` parcourt \`/proc\`, \`/sys\`, \`/dev\` → risque OOM/blocage). ` +
            `Cible des dossiers précis (\`/etc\`, \`/boot\`, \`/var/log\`, \`/usr/lib\`, etc.) ou exclus \`proc\`, \`sys\` et \`dev\` via \`--exclude-dir\`.`
          )
        }
      }
    } else if (bin === "rg" || bin === "bgrep") {
      const { positionals, hasExplicitPatternFlag } = parseSearchArgs(
        args,
        /^-[gmutABC]$/,
        new Set(["--glob", "--type"]),
      )
      const pathArgs = hasExplicitPatternFlag ? positionals : positionals.slice(1)
      if (pathArgs.includes("/")) {
        return (
          `[delegation-guard] Scan récursif non borné sur \`/\` interdit (\`${bin}\` sur \`/\`). ` +
          `Cible des dossiers précis (\`/etc\`, \`/boot\`, \`/var/log\`, \`/usr/lib\`, etc.).`
        )
      }
    } else if (bin === "find" || bin === "bfd") {
      const paths: string[] = []
      for (const a of args) {
        if (a === "-H" || a === "-L" || a === "-P") continue
        if (a.startsWith("-") || a === "!" || a === "(" || a === ")") break
        paths.push(a)
      }
      const isRoot = paths.some((raw) => {
        if (!raw) return false
        const norm = posix.normalize(raw)
        return norm === "/" || norm === "/." || (norm === "." && process.cwd() === "/")
      })
      if (isRoot) {
        const hasXdev = args.includes("-xdev") || args.includes("-mount")
        const maxDepthIdx = args.indexOf("-maxdepth")
        const isShallow = maxDepthIdx >= 0 && Number(args[maxDepthIdx + 1]) <= 1
        const low = seg.toLowerCase()
        if (!hasXdev && !isShallow && !(low.includes("/proc") && low.includes("/sys") && low.includes("-prune"))) {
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

const SESSION_API_CURL_RE =
  /https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/api\/(?:experimental\/)?session\/[A-Za-z0-9_-]+\/(?:interrupt|abort|status)\b/
const SESSION_CONTROL_PIPE_BINS = new Set(["head", "tail", "grep", "echo", "printf"])

export function isOpenCodeSessionControl(cmd: string): boolean {
  if (!cmd) return false
  const segs = splitShellSegments(cmd)
  if (segs.length === 0) return false
  let hasSessionApiCurl = false
  for (const seg of segs) {
    if (hasUnquotedRedirection(seg)) return false
    const tokens = stripLeadingEnvAndWrappers(tokenizeSimpleCommand(seg))
    if (tokens.length === 0) continue
    const bin = binName(tokens[0])
    if (bin === "curl") {
      if (!SESSION_API_CURL_RE.test(seg)) return false
      hasSessionApiCurl = true
    } else if (!SESSION_CONTROL_PIPE_BINS.has(bin)) {
      return false
    }
  }
  return hasSessionApiCurl
}

const SED_ADDR_ATOM = String.raw`(?:[0-9]+|\$|~[0-9]+|\+[0-9]+|/(?:\\.|[^/\\])*/[IM]*)`
const SED_ADDRESS = String.raw`(?:${SED_ADDR_ATOM}(?:,${SED_ADDR_ATOM})?)?!?`
const SED_PREFIX_RE = new RegExp(String.raw`^\s*(?:\d+|\$|~[0-9]+|\+[0-9]+)?(?:,(?:\d+|\$|~[0-9]+|\+[0-9]+))?$`)
const SED_ADDRESS_STRIP_RE = new RegExp(String.raw`^\s*(?:${SED_ADDRESS}\s*)?`)
const SED_ADDRESS_FULL_RE = new RegExp(String.raw`^\s*(?:${SED_ADDRESS}\s*)?$`)
const SED_SIMPLE_COMMAND_RE = /^(?:p|P|q|Q|d|D|=|n|N|l|g|G|h|H|x|z)(?:\s+[0-9]+)?$/
const SED_SAFE_LONG_FLAGS = new Set([
  "--posix", "--regexp-extended", "--separate", "--unbuffered", "--sandbox", "--debug", "--follow-symlinks",
])

function sedSubstituteFlags(clause: string): string | null {
  let i = 1
  while (i < clause.length && /\s/.test(clause[i])) i++
  if (i >= clause.length) return null
  const delim = clause[i++]
  if (delim === "\\" || /\s/.test(delim)) return null
  let parts = 0
  let escaped = false
  for (; i < clause.length; i++) {
    const ch = clause[i]
    if (escaped) { escaped = false; continue }
    if (ch === "\\") { escaped = true; continue }
    if (ch === delim && ++parts === 2) return clause.slice(i + 1)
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
    if (ch === "\\" && !escaped) { cur += ch; escaped = true; continue }
    if (escaped) { escaped = false; if (ch !== "\n") cur += ch; continue }
    if (subDelim !== null) {
      cur += ch
      if (ch === subDelim && ++subFields >= 2) subDelim = null
      continue
    }
    if (inAddrRegex) { cur += ch; if (ch === "/") inAddrRegex = false; continue }
    if (ch === "\n" || ch === ";") {
      if (cur.trim()) clauses.push(cur.trim())
      cur = ""
      inAddrRegex = false
      continue
    }
    cur += ch
    if (ch === "/" && SED_PREFIX_RE.test(cur.slice(0, -1))) { inAddrRegex = true; continue }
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
    return flags !== null && !/[wWe]/.test(flags)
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
    if (!endOfOpts && a === "--") { endOfOpts = true; continue }
    if (!endOfOpts && a.startsWith("--")) {
      if (a === "--quiet" || a === "--silent") { quiet = true; continue }
      if (a === "--expression") {
        if (++i >= args.length) return false
        scripts.push(args[i]); continue
      }
      if (a.startsWith("--expression=")) { scripts.push(a.slice(13)); continue }
      if (SED_SAFE_LONG_FLAGS.has(a) || /^--line-length=[0-9]+$/.test(a)) continue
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
        if (attached) scripts.push(attached)
        else if (++i < args.length) scripts.push(args[i])
        else return false
        continue
      }
      if (!/^[nErsuz]*$/.test(flags)) return false
      if (flags.includes("n")) quiet = true
      continue
    }
    if (scripts.length === 0 && !hasPositional) { scripts.push(a); hasPositional = true }
  }
  if (!quiet || scripts.length === 0) return false
  return scripts.every((s) => splitSedClauses(s).every(isSafeReadOnlySedClause))
}

function isSafeReadOnlyFind(tokens: string[]): boolean {
  return !tokens.slice(1).some((t) => FIND_MUTATING_FLAGS.has(t))
}

function isSafeReadOnlySystemctl(tokens: string[]): boolean {
  const sub = tokens.slice(1).find((t) => !t.startsWith("-"))
  return Boolean(sub && READONLY_SYSTEMCTL_SUBCMDS.has(sub))
}

function isSafeReadOnlyAdb(tokens: string[]): boolean {
  let i = 1
  while (i < tokens.length && tokens[i].startsWith("-")) {
    const flag = tokens[i++]
    if ((flag === "-s" || flag === "-t" || flag === "-H" || flag === "-P") && i < tokens.length) i++
  }
  const sub = tokens[i]
  if (!sub) return false
  if (sub === "devices" || sub === "get-state" || sub === "get-serialno" || sub === "version") return true
  if (sub !== "shell") return false
  const rest = tokens.slice(i + 1)
  if (rest.length === 0 || /[><;|&`]|\$\(/.test(rest.join(" "))) return false
  const inner = rest.length === 1 ? tokenizeSimpleCommand(rest[0]) : rest
  if (inner.length === 0) return false
  return (
    READONLY_ADB_SHELL_BINS.has(inner[0]) ||
    (inner[0] === "pm" && inner[1] === "list") ||
    (inner[0] === "settings" && (inner[1] === "get" || inner[1] === "list"))
  )
}

const READONLY_BIN_CHECKS: Record<string, (tokens: string[]) => boolean> = {
  env: (tokens) => !tokens.slice(1).some((t) => isUntrustedFlag("env", t)),
  command: isCommandQuery,
  git: (tokens) => {
    const sub = tokens.slice(1).find((t) => !t.startsWith("-"))
    return Boolean((sub && READONLY_GIT_SUBCMDS.has(sub)) || (sub === "worktree" && tokens.includes("list")))
  },
  pacman: (tokens) => {
    const flags = tokens.slice(1).filter((t) => t.startsWith("-"))
    return flags.length > 0 && flags.every((f) => /^-[Qq][a-zA-Z]*$/.test(f))
  },
  sed: isSafeReadOnlySed,
  find: isSafeReadOnlyFind,
  systemctl: isSafeReadOnlySystemctl,
  adb: isSafeReadOnlyAdb,
}

export function isReadOnlyShellCommand(cmd: string): boolean {
  if (!cmd.trim()) return false
  const segs = splitShellSegments(cmd)
  if (segs.length === 0) return false
  for (const seg of segs) {
    if (hasUnquotedRedirection(seg)) return false
    const tokens = stripLeadingEnvAndWrappers(tokenizeSimpleCommand(seg))
    if (tokens.length === 0) continue
    const bin = binName(tokens[0])
    const check = READONLY_BIN_CHECKS[bin]
    if (check) {
      if (!check(tokens)) return false
      continue
    }
    if (!READONLY_SHELL_BINS.has(bin)) return false
  }
  return true
}
