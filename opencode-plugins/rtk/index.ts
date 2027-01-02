// Thin transport shim for `rtk hook opencode` (OpenCode 2.x `setup` + 1.x `server`).
// Uses node:child_process.execFile and PATH discovery instead of Bun's `$`.

import { execFile } from "node:child_process"
import { existsSync, statSync } from "node:fs"
import { homedir } from "node:os"
import { basename, delimiter, dirname, isAbsolute, join } from "node:path"

type Answer = { command?: string }

const NEGATIVE_PROBE_TTL_MS = 30_000
const NO_REWRITE_CACHE_MAX = 128
const NO_REWRITE_CACHE_TTL_MS = 30_000
const noRewriteCache = new Map<string, number>()

let cachedRtkPath: string | null = null
let probedBin: { bin: string; capable: boolean; expiresAt?: number } | null = null
let activeSetupDispose: (() => void) | null = null
let activeSetupSeq = 0

function disposeActiveSetup(): void {
  const dispose = activeSetupDispose
  activeSetupDispose = null
  try { dispose?.() } catch { /* ignore */ }
}

export function _resetCachedRtkPath(): void {
  cachedRtkPath = null
  probedBin = null
}

export function clearNoRewriteCacheForTest(): void {
  noRewriteCache.clear()
}

function isRegularRtkFile(filePath: string): boolean {
  try { return existsSync(filePath) && !statSync(filePath).isDirectory() }
  catch { return false }
}

function probeDirsForRtk(dirs: string[], exts: string[]): string | null {
  for (const dir of dirs) {
    for (const ext of exts) {
      const fullPath = join(dir, `rtk${ext}`)
      if (isRegularRtkFile(fullPath)) return fullPath
    }
  }
  return null
}

function reachableAsRtk(bin: string, exts: string[]): boolean {
  const fold = (s: string) => (process.platform === "win32" ? s.toLowerCase() : s)
  const name = fold(basename(bin))
  return isAbsolute(bin) && exts.some((ext) => name === fold(`rtk${ext}`)) && isRegularRtkFile(bin)
}

export function candidateRtkDirs(): string[] {
  const home = homedir()
  const dirs = [
    join(home, ".cargo", "bin"),
    join(home, ".local", "bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
  ]
  if (process.platform === "win32") {
    if (process.env.LOCALAPPDATA) dirs.push(join(process.env.LOCALAPPDATA, "cargo", "bin"))
    if (process.env.ProgramFiles) dirs.push(join(process.env.ProgramFiles, "rtk"))
    if (process.env["ProgramFiles(x86)"]) dirs.push(join(process.env["ProgramFiles(x86)"], "rtk"))
  }
  return dirs
}

export function resolveRtkPath(): string | null {
  if (cachedRtkPath && isRegularRtkFile(cachedRtkPath)) return cachedRtkPath
  const exts = process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";") : [""]
  const rtkBinEnv = process.env.RTK_BIN

  const pathMatch = probeDirsForRtk((process.env.PATH ?? "").split(delimiter).filter(Boolean), exts)
  if (pathMatch) {
    if (rtkBinEnv && rtkBinEnv !== pathMatch) {
      console.warn(`[rtk] RTK_BIN=${rtkBinEnv} ignored: ${pathMatch} is on PATH, so it is the rtk OpenCode's shell runs`)
    }
    return (cachedRtkPath = pathMatch)
  }
  if (rtkBinEnv) {
    if (reachableAsRtk(rtkBinEnv, exts)) return (cachedRtkPath = rtkBinEnv)
    console.warn(`[rtk] RTK_BIN=${rtkBinEnv} ignored: it must be an absolute path to a file named rtk`)
  }
  return (cachedRtkPath = probeDirsForRtk(candidateRtkDirs(), exts))
}

export function appendRtkDirToPath(env: Record<string, any>, rtkDir: string): void {
  const isPathKey = (k: string) => (process.platform === "win32" ? k.toUpperCase() === "PATH" : k === "PATH")
  const pathKey = Object.keys(env).find(isPathKey) ?? Object.keys(process.env).find(isPathKey) ?? "PATH"
  const currentPath = env[pathKey] ?? process.env[pathKey] ?? ""
  if (!currentPath) env[pathKey] = rtkDir
  else if (!currentPath.split(delimiter).includes(rtkDir)) env[pathKey] = `${currentPath}${delimiter}${rtkDir}`
}

export function probeRtkHookOpencode(rtkBin: string): Promise<boolean> {
  if (probedBin?.bin === rtkBin && (probedBin.capable || (probedBin.expiresAt !== undefined && Date.now() < probedBin.expiresAt))) {
    return Promise.resolve(probedBin.capable)
  }
  return new Promise((resolve) => {
    execFile(rtkBin, ["hook", "opencode", "--help"], { encoding: "utf8", timeout: 3000, windowsHide: true }, (error) => {
      probedBin = error
        ? { bin: rtkBin, capable: false, expiresAt: Date.now() + NEGATIVE_PROBE_TTL_MS }
        : { bin: rtkBin, capable: true }
      resolve(!error)
    })
  })
}

export function runHookOpencode(rtkBin: string, command: string, agent?: string, timeoutMs = 3000): Promise<string | null> {
  const cacheKey = `${rtkBin}\0${agent ?? ""}\0${command}`
  const cachedUntil = noRewriteCache.get(cacheKey)
  if (cachedUntil !== undefined) {
    if (Date.now() < cachedUntil) return Promise.resolve(null)
    noRewriteCache.delete(cacheKey)
  }

  const argv = agent ? ["hook", "opencode", "--agent", agent, command] : ["hook", "opencode", command]
  return new Promise((resolve) => {
    execFile(rtkBin, argv, { encoding: "utf8", timeout: timeoutMs, windowsHide: true }, (error, stdout) => {
      if (error) return resolve(null)
      let answer: Answer
      try { answer = JSON.parse(String(stdout ?? "").trim() || "{}") }
      catch { return resolve(null) }
      const rewritten = typeof answer?.command === "string" ? answer.command.trim() : ""
      if (rewritten && rewritten !== command) {
        noRewriteCache.delete(cacheKey)
        return resolve(rewritten)
      }
      if (noRewriteCache.size >= NO_REWRITE_CACHE_MAX) {
        const oldest = noRewriteCache.keys().next().value
        if (oldest !== undefined) noRewriteCache.delete(oldest)
      }
      noRewriteCache.set(cacheKey, Date.now() + NO_REWRITE_CACHE_TTL_MS)
      resolve(null)
    })
  })
}

export async function tryRewriteCommand(toolName: string, command: unknown, agent?: string): Promise<string | null> {
  const tool = String(toolName ?? "").toLowerCase()
  if ((tool !== "bash" && tool !== "shell") || typeof command !== "string" || !command.trim()) return null
  if (process.env.RTK_DISABLED === "1") return null
  const rtkBin = resolveRtkPath()
  return rtkBin ? runHookOpencode(rtkBin, command, agent) : null
}

async function ensureRtkUsable(): Promise<string | null> {
  const rtkBin = resolveRtkPath()
  if (!rtkBin) {
    console.warn("[rtk] rtk binary not found (checked PATH, RTK_BIN and the standard install directories) — plugin disabled")
    return null
  }
  if (!(await probeRtkHookOpencode(rtkBin))) {
    console.warn(`[rtk] ${rtkBin} has no \`rtk hook opencode\` subcommand — plugin disabled`)
    return null
  }
  return rtkBin
}

const RtkOpenCodePlugin = {
  id: "rtk",

  async setup(ctx: any) {
    const seq = ++activeSetupSeq
    disposeActiveSetup()
    let rtkBin: string | null
    try { rtkBin = await ensureRtkUsable() } catch { return }
    if (!rtkBin || seq !== activeSetupSeq) return
    const rtkDir = dirname(rtkBin)

    const hookCalls: Promise<any>[] = []
    if (typeof ctx?.shell?.hook === "function") {
      hookCalls.push(Promise.resolve(ctx.shell.hook("create.before", (e: any) => {
        if (!e) return
        if (!e.env) e.env = {}
        appendRtkDirToPath(e.env, rtkDir)
      })))
    }
    if (typeof ctx?.tool?.hook === "function") {
      hookCalls.push(Promise.resolve(ctx.tool.hook("execute.before", async (e: any) => {
        if (!e?.input || typeof e.input !== "object") return
        const rewritten = await tryRewriteCommand(String(e.tool ?? ""), e.input.command, typeof e.agent === "string" ? e.agent : undefined)
        if (rewritten) e.input.command = rewritten
      })))
    }

    const results = await Promise.allSettled(hookCalls)
    const registrations: any[] = []
    const errors: unknown[] = []
    for (const r of results) {
      if (r.status === "fulfilled") { if (r.value) registrations.push(r.value) }
      else errors.push(r.reason)
    }
    let disposed = false
    const dispose = () => {
      if (disposed) return
      disposed = true
      if (activeSetupDispose === dispose) activeSetupDispose = null
      for (const r of registrations) {
        try { if (typeof r?.dispose === "function") void r.dispose() } catch { /* ignore */ }
      }
    }
    if (errors.length > 0) { dispose(); throw errors[0] }
    if (seq !== activeSetupSeq) { dispose(); return }
    activeSetupDispose = dispose
    return dispose
  },

  async server() {
    let rtkBin: string | null
    try { rtkBin = await ensureRtkUsable() } catch { return {} }
    if (!rtkBin) return {}
    const rtkDir = dirname(rtkBin)

    return {
      "shell.env": (_input: any, output: any) => {
        if (!output) return
        if (!output.env) output.env = {}
        appendRtkDirToPath(output.env, rtkDir)
      },
      "tool.execute.before": async (input: any, output: any) => {
        if (!output?.args || typeof output.args !== "object") return
        const rewritten = await tryRewriteCommand(String(input?.tool ?? ""), output.args.command)
        if (rewritten) output.args.command = rewritten
      },
    }
  },
}

export default RtkOpenCodePlugin
export { RtkOpenCodePlugin }
