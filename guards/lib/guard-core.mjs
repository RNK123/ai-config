import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import vm from 'node:vm';

const MAX_BYTES = 262_144;
const EXEC_TIMEOUT_MS = 2000;
const CHECKED_EXTS = new Set(['.json', '.py', '.js', '.mjs', '.cjs', '.sh', '.bash']);

export function resolveTargetPath(rawPath, cwd = process.cwd()) {
  if (typeof rawPath !== 'string') return '';
  let s = rawPath.trim();
  if (!s) return '';
  const home = os.homedir();
  if (s === '~') s = home;
  else if (s.startsWith('~/')) s = home + s.slice(1);
  s = s.replace(/\$\{HOME\}/g, home).replace(/\$HOME/g, home);
  if (!path.isAbsolute(s)) s = path.resolve(cwd, s);
  return path.normalize(s);
}

const BACKUP_SUFFIXES = ['.bak', '.old', '.orig', '.tmp', '.swp', '~'];
function stripBackup(p) {
  let base = path.basename(p);
  for (const suf of BACKUP_SUFFIXES) {
    if (suf === '~') {
      if (base.endsWith('~')) base = base.slice(0, -1);
    } else if (base.endsWith(suf)) {
      base = base.slice(0, -suf.length);
    }
  }
  // .backup.*
  const m = base.match(/\.backup\.[^.]+$/);
  if (m) base = base.slice(0, -m[0].length);
  return path.join(path.dirname(p), base);
}

const SPECIAL_SECRET_BASES = new Set(['free-router.env', 'service.json', 'opencode.db', '.netrc', '.npmrc', '.pypirc']);
const PROTECTED_SECRET_REL = [
  ['.claude', '.credentials.json'],
  ['.codex', 'auth.json'],
  ['.local', 'share', 'opencode', 'auth.json'],
  ['.aws', 'credentials'],
  ['.kube', 'config'],
  ['.docker', 'config.json'],
];
const CIRCUIT_BREAKER_REL = [
  ['.gemini', 'config', 'hooks', 'dir'],
  ['.gemini', 'config', 'hooks.json', 'file'],
  ['.gemini', 'config', 'agy-guard.json', 'file'],
  ['.config', 'opencode', 'plugins', 'dir'],
  ['.claude', 'hooks', 'dir'],
  ['.claude', 'settings.json', 'file'],
  ['.codex', 'hooks', 'dir'],
  ['.codex', 'hooks.json', 'file'],
  ['.codex', 'rules', 'dir'],
  ['.local', 'share', 'ai-config', 'hooks-lib', 'dir'],
  ['.local', 'share', 'git-hooks', 'dir'],
];

export function isProtectedSecretPath(rawPath, cwd = process.cwd()) {
  const p = resolveTargetPath(rawPath, cwd);
  if (!p) return null;
  const stripped = stripBackup(p);
  const base = path.basename(stripped);
  const normHome = path.normalize(os.homedir());

  if (/\.(?:template|example|sample)$/.test(base)) return null;
  if (base === '.env' || base.startsWith('.env.')) return 'protected secret path: .env';
  if (SPECIAL_SECRET_BASES.has(base)) return `protected secret path: ${base}`;

  if (PROTECTED_SECRET_REL.some((parts) => stripped === path.join(normHome, ...parts))) {
    return 'protected secret path';
  }
  if (stripped.startsWith(path.join(normHome, '.ssh') + path.sep) && base.startsWith('id_') && !base.endsWith('.pub')) {
    return 'protected secret path: ssh key';
  }
  if (stripped.startsWith(path.join(normHome, '.gnupg') + path.sep) && base.startsWith('private-keys')) {
    return 'protected secret path: gpg';
  }
  if (stripped === '/etc/shadow') return 'protected secret path: /etc/shadow';
  if (/^\/proc\/[^/]+\/environ$/.test(stripped)) return 'protected secret path: environ';
  return null;
}

export function isCircuitBreakerPath(rawPath, cwd = process.cwd()) {
  const p = resolveTargetPath(rawPath, cwd);
  if (!p) return null;
  const normHome = path.normalize(os.homedir());
  for (const entry of CIRCUIT_BREAKER_REL) {
    const kind = entry[entry.length - 1];
    const base = path.join(normHome, ...entry.slice(0, -1));
    if (p === base || (kind === 'dir' && p.startsWith(base + path.sep))) return 'circuit breaker path';
  }
  return null;
}

function tokenizeShell(cmd) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (const c of cmd) {
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (/\s/.test(c)) {
      if (cur) { tokens.push(cur); cur = ''; }
    } else if ('><|;&()'.includes(c)) {
      if (cur) { tokens.push(cur); cur = ''; }
      tokens.push(c);
    } else {
      cur += c;
    }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

export function checkSecretCommand(cmdLine, cwd = process.cwd()) {
  if (typeof cmdLine !== 'string') return null;
  const trimmed = cmdLine.trim();
  if (!trimmed) return null;

  // env dumps
  if (/^\s*printenv\b/.test(trimmed)) return 'secret dump: printenv';
  // bare env with no command/flags
  if (/^\s*env\s*$/.test(trimmed)) return 'secret dump: env';
  // env with only flags like -0? Allow env -u LD_PRELOAD ... and env FOO=bar cmd
  const envMatch = trimmed.match(/^\s*env\s+(.*)$/);
  if (envMatch) {
    const rest = envMatch[1].trim();
    // if rest has no '=' assignment and no command after flags? detect dump patterns
    if (/^(-[a-zA-Z]\s*)+$/.test(rest)) return 'secret dump: env flags';
  }
  if (/\bexport\s+-p\b/.test(trimmed)) return 'secret dump: export -p';
  if (/\bdeclare\s+-x\b/.test(trimmed)) return 'secret dump: declare -x';
  if (/^\s*set\s*$/.test(trimmed)) return 'secret dump: set';
  if (/\/proc\/[^/\s]+\/environ/.test(trimmed)) return 'secret dump: proc environ';
  if (/\bos\.environ\b/.test(trimmed) && /print|dump|json|pprint/i.test(trimmed)) return 'secret dump: os.environ';
  if (/\bprocess\.env\b/.test(trimmed) && /console\.log|JSON\.stringify|print/i.test(trimmed)) return 'secret dump: process.env';

  // token scan
  const tokens = tokenizeShell(cmdLine);
  for (const t of tokens) {
    const cleaned = t.replace(/^['"]|['"]$/g, '');
    if (!cleaned) continue;
    // skip redirections already tokenized as separate
    if (isProtectedSecretPath(cleaned, cwd)) return 'references protected secret path';
  }
  return null;
}

export function checkDestructiveCommand(cmdLine) {
  if (typeof cmdLine !== 'string') return null;
  const s = cmdLine.trim();
  if (!s) return null;
  // pipe to shell
  if (/\|\s*(sh|bash|zsh)\b/.test(s)) return 'pipe-to-shell';
  if (/\b(sh|bash)\s*<\(\s*(curl|wget)/.test(s)) return 'pipe-to-shell';
  // raw disk
  if (/\bmkfs/.test(s)) return 'raw disk op';
  if (/\bfdisk\b/.test(s)) return 'raw disk op';
  if (/\bparted\b/.test(s)) return 'raw disk op';
  if (/\bdd\b.*\bof=\/dev\//.test(s)) return 'raw disk op';
  // rm -rf catastrophic
  const rmMatch = s.match(/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(.+)|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(.+)/);
  if (rmMatch) {
    const targets = (rmMatch[1] || rmMatch[2] || '').split(/\s+/);
    for (const t of targets) {
      if (t === '/' || t === '/*' || t === '~' || t === '$HOME' || t === '${HOME}' || /^\/home\/[^/]+$/.test(t)) return 'catastrophic rm';
    }
  }
  // chmod/chown -R on /, ~, $HOME
  const permMatch = s.match(/\b(?:chmod|chown)\s+-R\s+\S+\s+(\S+)/);
  if (permMatch && (permMatch[1] === '/' || permMatch[1] === '~' || permMatch[1] === '$HOME' || permMatch[1] === '${HOME}')) {
    return 'recursive chmod/chown on root';
  }
  // git reset --hard, git clean
  if (/\bgit\s+reset\s+--hard\b/.test(s)) return 'git reset --hard';
  if (/\bgit\s+clean\s+(?:-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*x|-f\s+-d\s+-x|-x\s+-f\s+-d)/.test(s)) return 'git clean -fdx';
  // unbounded rg/grep/find on / or ~ or $HOME
  if (/\b(rg|grep|find)\b.*\s(\/|~|\$HOME|\$\{HOME\})\s*$/.test(s)) return 'unbounded search on root';
  return null;
}

export function checkForcePushCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !/\bgit\s+push\b/.test(cmdLine)) return null;
  if (/\s(?:--force(?:-with-lease)?|-f)\b/.test(cmdLine)) return 'force push';
  if (/\s\+[\w./-]+/.test(cmdLine)) return 'force push refspec';
  return null;
}

export function checkCircuitBreakerCommand(cmdLine, cwd = process.cwd()) {
  if (typeof cmdLine !== 'string') return null;
  const writeVerbs = /(?:>>?|\b(?:tee|cp|mv|rm|sed\s+-i|chmod|install|ln|python3?|node)\b)/;
  if (!writeVerbs.test(cmdLine)) return null;
  // read-only commands excluded (unless redirecting output)
  if (/^\s*(cat|ls|head|tail|stat|less|more)\b/.test(cmdLine.trim()) && !/>>?/.test(cmdLine)) return null;
  const tokens = tokenizeShell(cmdLine);
  for (const t of tokens) {
    const cleaned = t.replace(/^['"]|['"]$/g, '');
    if (isCircuitBreakerPath(cleaned, cwd)) return 'circuit breaker command';
  }
  return null;
}

const PARALLEL_FLAGS = [
  [/(--jobs)([= ])\s*\$\(.*?\)/g, '$1=$J'],
  [/(-j)(\s*)(\d+)/g, null],
  [/(--(?:jobs|maxWorkers|max-workers|test-threads|numprocesses))([= ])\s*(\d+)/g, null],
  [/(-n)(\s+)(\d+)/g, null],
  [/(CARGO_BUILD_JOBS|CMAKE_BUILD_PARALLEL_LEVEL)(=)(\d+)/g, null],
];

export function capParallelismFlags(cmdLine, maxJobs = 4) {
  if (typeof cmdLine !== 'string') return { command: cmdLine, changed: false };
  let out = '';
  let changed = false;
  const transform = (text) => {
    let t = text.replace(/-j\s*\$\(\s*nproc[^)]*\)/g, () => { changed = true; return `-j${maxJobs}`; });
    for (const [re, fixed] of PARALLEL_FLAGS) {
      t = t.replace(re, (m, flag, sep, n) => {
        if (fixed) { changed = true; return fixed.replace('$1', flag).replace('$J', String(maxJobs)); }
        if (Number(n) > maxJobs) { changed = true; return `${flag}${sep === '=' ? '=' : sep}${maxJobs}`; }
        return m;
      });
    }
    return t.replace(/\$\(nproc[^)]*\)/g, () => { changed = true; return String(maxJobs); });
  };
  let buf = '';
  for (let k = 0; k < cmdLine.length; k++) {
    const c = cmdLine[k];
    if (c === "'" || c === '"') {
      if (buf) { out += transform(buf); buf = ''; }
      let j = k + 1;
      while (j < cmdLine.length && cmdLine[j] !== c) j++;
      out += cmdLine.slice(k, j < cmdLine.length ? j + 1 : j);
      k = j;
    } else {
      buf += c;
    }
  }
  if (buf) out += transform(buf);
  return { command: out, changed };
}

function fileExistsExec(p) {
  try {
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function resolveCmdPrefix(binPath, env = process.env) {
  const dir = path.dirname(binPath);
  const pathDirs = String(env?.PATH || '').split(path.delimiter);
  if (pathDirs.includes(dir)) return path.basename(binPath);
  return binPath;
}

const wrapCommand = (binPath, cmd, env, hasMeta) => {
  const prefix = resolveCmdPrefix(binPath, env);
  return hasMeta ? `${prefix} bash -c '${cmd.replace(/'/g, "'\\''")}'` : `${prefix} ${cmd}`;
};

const BENCH_RE = /\bhyperfine\b|\bcargo\s+bench\b|pytest\b.*--benchmark|go\s+test\b.*-bench/;
const HEAVY_BUILD_RE = /\bcargo\s+(?:build|test|clippy|check)\b|\b(?:gradle|ninja|make|pytest|jest|vitest|tsc)\b|\.\/gradlew\b|cmake\s+--build\b|npx\s+(?:jest|vitest|tsc)\b|npm\s+(?:test|run\s+(?:build|test))\b|pnpm\s+(?:test|build)\b|go\s+(?:test|build)\b/;

export function rewriteBuildOrBenchCommand(cmdLine, opts = {}) {
  const bgBuildBin = opts.bgBuildBin || path.join(os.homedir(), '.local', 'bin', 'bg-build');
  const benchRunBin = opts.benchRunBin || path.join(os.homedir(), '.local', 'bin', 'bench-run');
  const env = opts.env || process.env;
  if (typeof cmdLine !== 'string') return { command: cmdLine, changed: false, reason: null };
  const { command: cmd, changed } = capParallelismFlags(cmdLine, opts.maxJobs ?? 4);
  if (/^(.*\/)?(bg-build|bench-run)\b/.test(cmd.trim())) return { command: cmd, changed, reason: null };
  const hasMeta = /[;&|]/.test(cmd);
  if (BENCH_RE.test(cmd) && fileExistsExec(benchRunBin)) {
    return { command: wrapCommand(benchRunBin, cmd, env, hasMeta), changed: true, reason: 'bench' };
  }
  if (HEAVY_BUILD_RE.test(cmd) && fileExistsExec(bgBuildBin)) {
    return { command: wrapCommand(bgBuildBin, cmd, env, hasMeta), changed: true, reason: 'build' };
  }
  return { command: cmd, changed, reason: null };
}

export function applyRtkHook(harness, payloadObj, rewrittenCmd, opts = {}) {
  const env = opts.env || process.env;
  if (env.RTK_DISABLED === '1') return null;
  const defaultRtk = path.join(os.homedir(), '.local', 'bin', 'rtk');
  const rtkBin = opts.rtkBin || (fileExistsExec(defaultRtk) ? defaultRtk : 'rtk');
  if (opts.rtkBin && !fileExistsExec(opts.rtkBin) && path.isAbsolute(opts.rtkBin)) return null;
  const trimmed = String(rewrittenCmd || '').trim();
  if (/^(.*\/)?(bench-run)\b/.test(trimmed) || /^rtk\s/.test(trimmed)) return null;
  const clone = JSON.parse(JSON.stringify(payloadObj || {}));
  const ti = clone?.tool_input || {};
  if (Object.prototype.hasOwnProperty.call(ti, 'command')) ti.command = rewrittenCmd;
  else if (Object.prototype.hasOwnProperty.call(ti, 'cmd')) ti.cmd = rewrittenCmd;
  clone.tool_input = ti;
  const input = JSON.stringify(clone);
  let out;
  try {
    out = execFileSync(rtkBin, ['hook', harness], { input, encoding: 'utf8', timeout: 2500, stdio: ['pipe', 'pipe', 'ignore'], env });
  } catch { return null; }
  if (!out || !out.trim()) return null;
  let parsed;
  try { parsed = JSON.parse(out); } catch { return null; }
  const hso = parsed?.hookSpecificOutput || {};
  const updated = hso?.updatedInput?.command ?? hso?.updatedInput?.cmd;
  const perm = hso?.permissionDecision;
  const reason = hso?.permissionDecisionReason;
  if (updated == null && perm == null && reason == null) return null;
  const res = {};
  if (updated != null) res.command = updated;
  if (perm != null) res.permissionDecision = perm;
  if (reason != null) res.permissionDecisionReason = reason;
  return res;
}

export function getStateDir(harness) {
  const envDir = process.env.AI_CONFIG_GUARD_STATE_DIR;
  const dir = envDir || path.join(os.tmpdir(), `ai-config-${harness}-guard-${process.getuid?.() ?? 0}`);
  try { fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch {}
  return dir;
}

function stateFile(harness, sessionId) {
  const safeId = String(sessionId || 'default').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) || 'default';
  return path.join(getStateDir(harness), `${safeId}.json`);
}
function readState(harness, sessionId) {
  try {
    const raw = fs.readFileSync(stateFile(harness, sessionId), 'utf8');
    return JSON.parse(raw);
  } catch { return {}; }
}
function writeState(harness, sessionId, st) {
  const file = stateFile(harness, sessionId);
  const tmp = `${file}.tmp.${process.pid}.${Math.random().toString(36).slice(2)}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(st), { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch {}
    fs.renameSync(tmp, file);
  } catch {
    try { fs.unlinkSync(tmp); } catch {}
  }
}

export function withStateLock(harness, sessionId, fn) {
  const file = stateFile(harness, sessionId);
  const lock = `${file}.lock`;
  const start = Date.now();
  let fd = null;
  while (true) {
    try {
      fd = fs.openSync(lock, 'wx', 0o600);
      try { fs.writeFileSync(fd, String(process.pid)); } catch {}
      break;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      let stale = false;
      try {
        const st = fs.statSync(lock);
        if (Date.now() - st.mtimeMs > 2000) stale = true;
      } catch { stale = true; }
      if (stale) {
        try { fs.unlinkSync(lock); } catch {}
        continue;
      }
      if (Date.now() - start >= 600) {
        throw new Error('state lock timeout');
      }
      const ms = Math.min(3 + Math.floor(Math.random() * 6), Math.max(1, 600 - (Date.now() - start)));
      const sab = new SharedArrayBuffer(4);
      const arr = new Int32Array(sab);
      Atomics.wait(arr, 0, 0, ms);
    }
  }
  try {
    return fn();
  } finally {
    try { if (fd !== null) fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(lock); } catch {}
  }
}

export function updateState(harness, sessionId, mutator) {
  return withStateLock(harness, sessionId, () => {
    const st = prune(readState(harness, sessionId));
    const res = typeof mutator === 'function' ? mutator(st) : undefined;
    writeState(harness, sessionId, st);
    return res;
  });
}
const TTL = 10 * 60 * 1000;

/** Forget failures after ten minutes, and anything written by an older version. */
function prune(st) {
  const now = Date.now();
  for (const [key, entry] of Object.entries(st)) {
    if (key === 'economy') continue;
    if (!/^(?:cmd|edit):/.test(key) || !(now - entry?.ts <= TTL)) delete st[key];
  }
  return st;
}

function recordFailure(harness, sessionId, key, failed) {
  updateState(harness, sessionId, (st) => {
    const e = st[key] || { failures: 0, ts: 0 };
    e.failures = failed ? (e.failures || 0) + 1 : 0;
    e.ts = Date.now();
    st[key] = e;
  });
}

function checkLoopGuard(harness, sessionId, key, message) {
  let result = null;
  updateState(harness, sessionId, (st) => {
    const e = st[key];
    if (e && e.failures >= 2) {
      e.failures = 0;
      e.ts = Date.now();
      st[key] = e;
      result = message;
    }
  });
  return result;
}

export const recordCommandOutcome = (harness, sessionId, cmd, failed) => recordFailure(harness, sessionId, `cmd:${cmd}`, failed);
export const checkCommandLoopGuard = (harness, sessionId, cmd) => checkLoopGuard(harness, sessionId, `cmd:${cmd}`, 'loop guard: repeated command failures');
export const recordEditOutcome = (harness, sessionId, filePath, failed) => recordFailure(harness, sessionId, `edit:${filePath}`, failed);
export const checkEditLoopGuard = (harness, sessionId, filePath) => checkLoopGuard(harness, sessionId, `edit:${filePath}`, 'loop guard: repeated edit failures');

export function resetEditFailures(harness, sessionId, filePath) {
  updateState(harness, sessionId, (st) => {
    const key = `edit:${filePath}`;
    if (st[key]) { st[key].failures = 0; st[key].ts = Date.now(); }
  });
}

function trimErr(msg) {
  return String(msg || '').replace(/\r/g, '').trim().slice(0, 450);
}
function runCheck(cmd, argv) {
  try {
    execFileSync(cmd, argv, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: EXEC_TIMEOUT_MS });
    return null;
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.killed) return null;
    const stderr = trimErr(err?.stderr || err?.stdout || err?.message);
    return stderr || 'Syntax check failed';
  }
}
function isJsoncPath(filePath) {
  const basename = path.basename(filePath);
  return /^(?:ts|js)config(?:\..+)?\.json$/i.test(basename) || (filePath.includes('/.vscode/') && filePath.endsWith('.json'));
}

export function checkFileSyntax(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (!CHECKED_EXTS.has(ext)) return null;
  let st;
  try { st = fs.statSync(filePath); } catch { return null; }
  if (!st.isFile() || st.size === 0 || st.size > MAX_BYTES) return null;
  if (ext === '.json') {
    if (isJsoncPath(filePath)) return null;
    try { JSON.parse(fs.readFileSync(filePath, 'utf8')); return null; }
    catch (err) { return trimErr(err?.message || 'Invalid JSON'); }
  }
  if (ext === '.py') {
    return runCheck('python3', ['-c', 'import ast, sys\ntry:\n  with open(sys.argv[1], "rb") as f:\n    ast.parse(f.read(), filename=sys.argv[1])\nexcept SyntaxError as e:\n  print(f"{e.__class__.__name__}: {e.msg} (line {e.lineno}, col {e.offset})", file=sys.stderr)\n  sys.exit(1)', filePath]);
  }
  if (ext === '.js' || ext === '.cjs') {
    try {
      let src = fs.readFileSync(filePath, 'utf8');
      if (src.startsWith('#!')) src = src.replace(/^#![^\n]*/, '');
      new vm.Script(src, { filename: filePath });
      return null;
    } catch (err) {
      const msg = String(err?.message || '');
      if (/\b(?:import|export)\b|Cannot use import statement|Unexpected token 'export'/.test(msg)) {
        return runCheck(process.execPath, ['--check', filePath]);
      }
      return trimErr(err?.stack?.split('\n').slice(0, 4).join('\n') || msg || 'SyntaxError');
    }
  }
  if (ext === '.mjs') return runCheck(process.execPath, ['--check', filePath]);
  if (ext === '.sh' || ext === '.bash') return runCheck('bash', ['-n', filePath]);
  return null;
}

export function cleanPatchRawPath(raw) {
  if (typeof raw !== 'string') return '';
  let s = raw.trim();
  if (s.length >= 2) {
    const first = s.charAt(0);
    const last = s.charAt(s.length - 1);
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      s = s.slice(1, -1).trim();
    }
  }
  return s;
}

export function extractPatchPaths(patchText, cwd = process.cwd()) {
  const paths = [];
  for (const entry of parsePatchFileDetails(patchText, cwd)) {
    paths.push(entry.path);
    if (entry.moveTo) paths.push(entry.moveTo);
  }
  return paths;
}

export function isFreeRouterInstalled(opts = {}) {
  if (typeof opts.freeRouterInstalled === 'boolean') return opts.freeRouterInstalled;
  const env = opts.env || process.env;
  if (env.AI_CONFIG_FORCE_FREE_ROUTER_OK === '1') return true;
  if (env.AI_CONFIG_FORCE_FREE_ROUTER_OK === '0') return false;
  const home = os.homedir();
  const binPath = opts.freeRouterBin || path.join(home, '.local', 'bin', 'free-router');
  const srvPath = opts.freeRouterServer || path.join(home, '.gemini', 'config', 'free-router', 'server.py');
  return fs.existsSync(binPath) || fs.existsSync(srvPath);
}

export function parsePatchFileDetails(patchText, cwd = process.cwd()) {
  if (typeof patchText !== 'string' || !patchText) return [];
  const entries = [];
  let cur = null;
  for (const line of patchText.split(/\r?\n/)) {
    const hdr = line.match(/^\*\*\* (Add|Update|Delete) File: (.+)$/);
    if (hdr) {
      if (cur) entries.push(cur);
      cur = { kind: hdr[1].toLowerCase(), path: resolveTargetPath(cleanPatchRawPath(hdr[2]), cwd), addedLines: 0, changedLines: 0 };
      continue;
    }
    const movM = line.match(/^\*\*\* Move to: (.+)$/);
    if (movM) {
      if (cur) cur.moveTo = resolveTargetPath(cleanPatchRawPath(movM[1]), cwd);
      continue;
    }
    if (line.startsWith('*** End Patch')) {
      if (cur) { entries.push(cur); cur = null; }
      continue;
    }
    if (!cur || line.startsWith('@@')) continue;
    if (cur.kind === 'add') {
      if (line.length > 0 || cur.addedLines > 0) {
        cur.addedLines += 1;
        cur.changedLines += 1;
      }
    } else if (cur.kind === 'update') {
      if ((line.startsWith('+') && !line.startsWith('+++')) || (line.startsWith('-') && !line.startsWith('---'))) {
        cur.changedLines += 1;
        if (line.startsWith('+')) cur.addedLines += 1;
      }
    }
  }
  if (cur) entries.push(cur);
  return entries;
}

export function getSubagentNudge(toolName, toolInput = {}) {
  if (toolName !== 'Agent' && toolName !== 'Task') return null;
  const ti = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const model = String(ti.model || '').trim().toLowerCase();
  if (!model || model.includes('opus')) {
    return 'Coordinator reminder (model hierarchy): you are the big model, the brain: plan, split the work, write briefs and review what comes back; small models execute. Delegate execution first to free-router (bulk reads, drafts, mechanical edits) and to small subagents (haiku to explore, sonnet to code). Keep the big model (Opus) for coordination, hard design or bugs, integration and the final check, never for running routine work yourself.';
  }
  return null;
}
