import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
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

const ALLOWED_SECRET_TEMPLATES = new Set(['.env.template', '.env.example', '.env.sample']);

export function isProtectedSecretPath(rawPath, cwd = process.cwd()) {
  const p = resolveTargetPath(rawPath, cwd);
  if (!p) return null;
  const stripped = stripBackup(p);
  const base = path.basename(stripped);
  const home = os.homedir();
  const normHome = path.normalize(home);

  // template/example/sample allow
  if (base.endsWith('.template') || base.endsWith('.example') || base.endsWith('.sample')) return null;
  if (ALLOWED_SECRET_TEMPLATES.has(base)) return null;

  // .env or .env.*
  if (base === '.env' || (base.startsWith('.env.') && !ALLOWED_SECRET_TEMPLATES.has(base))) {
    return 'protected secret path: .env';
  }

  const special = new Set(['free-router.env', 'service.json', 'opencode.db', '.netrc', '.npmrc', '.pypirc']);
  if (special.has(base)) return `protected secret path: ${base}`;

  const protectedExact = [
    path.join(normHome, '.claude', '.credentials.json'),
    path.join(normHome, '.codex', 'auth.json'),
    path.join(normHome, '.local', 'share', 'opencode', 'auth.json'),
    path.join(normHome, '.aws', 'credentials'),
    path.join(normHome, '.kube', 'config'),
    path.join(normHome, '.docker', 'config.json'),
  ];
  for (const e of protectedExact) {
    if (stripped === e) return 'protected secret path';
  }
  // .ssh/id_* except *.pub
  const sshDir = path.join(normHome, '.ssh');
  if (stripped.startsWith(sshDir + path.sep)) {
    const b = path.basename(stripped);
    if (b.startsWith('id_') && !b.endsWith('.pub')) return 'protected secret path: ssh key';
  }
  // .gnupg/private-keys*
  const gpgDir = path.join(normHome, '.gnupg');
  if (stripped.startsWith(gpgDir + path.sep)) {
    const b = path.basename(stripped);
    if (b.startsWith('private-keys')) return 'protected secret path: gpg';
  }
  if (stripped === '/etc/shadow') return 'protected secret path: /etc/shadow';
  // /proc/*/environ
  if (/^\/proc\/[^/]+\/environ$/.test(stripped)) return 'protected secret path: environ';
  return null;
}

export function isCircuitBreakerPath(rawPath, cwd = process.cwd()) {
  const p = resolveTargetPath(rawPath, cwd);
  if (!p) return null;
  const home = os.homedir();
  const normHome = path.normalize(home);
  const candidates = [
    [path.join(normHome, '.gemini', 'config', 'hooks'), 'dir'],
    [path.join(normHome, '.gemini', 'config', 'hooks.json'), 'file'],
    [path.join(normHome, '.gemini', 'config', 'agy-guard.json'), 'file'],
    [path.join(normHome, '.config', 'opencode', 'plugins'), 'dir'],
    [path.join(normHome, '.claude', 'hooks'), 'dir'],
    [path.join(normHome, '.claude', 'settings.json'), 'file'],
    [path.join(normHome, '.codex', 'hooks'), 'dir'],
    [path.join(normHome, '.codex', 'hooks.json'), 'file'],
    [path.join(normHome, '.codex', 'rules'), 'dir'],
    [path.join(normHome, '.local', 'share', 'ai-config', 'hooks-lib'), 'dir'],
    [path.join(normHome, '.local', 'share', 'git-hooks'), 'dir'],
  ];
  for (const [base, kind] of candidates) {
    if (kind === 'dir') {
      if (p === base || p.startsWith(base + path.sep)) {
        // exclude git repo working copies
        if (p.includes('/ai-config/claude-code/hooks/') && !p.startsWith(normHome + '/.claude')) {
          // allow only if under home live path; already checked prefix
        }
        return 'circuit breaker path';
      }
    } else {
      if (p === base) return 'circuit breaker path';
    }
  }
  // Must NOT trigger for paths inside a git repo working copy.
  // Heuristic: if path contains a '.git' ancestor or is under a repo working copy not in home live dirs.
  // We already only match home live dirs above, so repo copies won't match. Nothing more needed.
  return null;
}

function tokenizeShell(cmd) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let i = 0;
  while (i < cmd.length) {
    const c = cmd[i];
    if (quote) {
      if (c === quote) { quote = null; }
      else cur += c;
      i++;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; i++; continue; }
    if (/\s/.test(c)) {
      if (cur) { tokens.push(cur); cur = ''; }
      i++;
      continue;
    }
    if (c === '>' || c === '<' || c === '|' || c === ';' || c === '&' || c === '(' || c === ')') {
      if (cur) { tokens.push(cur); cur = ''; }
      tokens.push(c);
      i++;
      continue;
    }
    cur += c;
    i++;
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
  if (/\b(chmod|chown)\s+-R\b/.test(s)) {
    if (/\s(\/|~|\$HOME|\$\{HOME\})\s*$/.test(s) || /\s(\/|~|\$HOME|\$\{HOME\})\s/.test(s)) {
      // check target
      const m = s.match(/\b(chmod|chown)\s+-R\s+\S+\s+(\S+)/);
      if (m && (m[2] === '/' || m[2] === '~' || m[2] === '$HOME' || m[2] === '${HOME}')) return 'recursive chmod/chown on root';
    }
  }
  // git reset --hard, git clean
  if (/\bgit\s+reset\s+--hard\b/.test(s)) return 'git reset --hard';
  if (/\bgit\s+clean\s+-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*x/.test(s)) return 'git clean -fdx';
  if (/\bgit\s+clean\s+-f\s+-d\s+-x/.test(s)) return 'git clean -fdx';
  if (/\bgit\s+clean\s+-x\s+-f\s+-d/.test(s)) return 'git clean -fdx';
  // unbounded rg/grep/find on / or ~ or $HOME
  const unbounded = s.match(/\b(rg|grep|find)\b.*\s(\/|~|\$HOME|\$\{HOME\})\s*$/);
  if (unbounded) {
    // allow find . etc already not matching
    return 'unbounded search on root';
  }
  return null;
}

export function checkForcePushCommand(cmdLine) {
  if (typeof cmdLine !== 'string') return null;
  if (!/\bgit\s+push\b/.test(cmdLine)) return null;
  if (/\s--force\b/.test(cmdLine) || /\s-f\b/.test(cmdLine)) return 'force push';
  if (/\s--force-with-lease\b/.test(cmdLine)) return 'force push';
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

export function capParallelismFlags(cmdLine, maxJobs = 4) {
  if (typeof cmdLine !== 'string') return { command: cmdLine, changed: false };
  // Process outside quotes: simple regex on whole string but skip quoted segments.
  // We'll do char-by-char tracking.
  let out = '';
  let changed = false;
  let i = 0;
  let inSingle = false, inDouble = false;
  // We'll apply regex replacements only to unquoted portions by scanning.
  // Simpler: split into quoted/unquoted chunks.
  const chunks = [];
  let buf = '';
  let quote = null;
  for (let k = 0; k < cmdLine.length; k++) {
    const c = cmdLine[k];
    if (quote) {
      buf += c;
      if (c === quote) { quote = null; }
      continue;
    }
    if (c === "'" || c === '"') {
      chunks.push({ q: false, text: buf }); buf = '';
      chunks.push({ q: true, text: c }); // start
      // accumulate until close
      let j = k + 1;
      let inner = '';
      while (j < cmdLine.length && cmdLine[j] !== c) { inner += cmdLine[j]; j++; }
      chunks.push({ q: true, text: inner });
      if (j < cmdLine.length) { chunks.push({ q: true, text: c }); j++; }
      k = j - 1;
      continue;
    }
    buf += c;
  }
  if (buf) chunks.push({ q: false, text: buf });

  const transform = (text) => {
    let t = text;
    // -jN or -j N
    t = t.replace(/-j\s*\$\(\s*nproc[^)]*\)/g, (m) => { changed = true; return `-j${maxJobs}`; });
    t = t.replace(/-j(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return `-j${maxJobs}`; } return m; });
    t = t.replace(/-j\s+(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return `-j ${maxJobs}`; } return m; });
    // --jobs[= ]N
    t = t.replace(/--jobs[= ]\s*\$\(.*?\)/g, (m) => { changed = true; return `--jobs=${maxJobs}`; });
    t = t.replace(/--jobs[= ]\s*(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return m.includes('=') ? `--jobs=${maxJobs}` : `--jobs ${maxJobs}`; } return m; });
    t = t.replace(/--maxWorkers[= ]\s*(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return m.includes('=') ? `--maxWorkers=${maxJobs}` : `--maxWorkers ${maxJobs}`; } return m; });
    t = t.replace(/--max-workers[= ]\s*(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return m.includes('=') ? `--max-workers=${maxJobs}` : `--max-workers ${maxJobs}`; } return m; });
    t = t.replace(/--test-threads[= ]\s*(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return m.includes('=') ? `--test-threads=${maxJobs}` : `--test-threads ${maxJobs}`; } return m; });
    t = t.replace(/-n\s+(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return `-n ${maxJobs}`; } return m; });
    t = t.replace(/--numprocesses[= ]\s*(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return m.includes('=') ? `--numprocesses=${maxJobs}` : `--numprocesses ${maxJobs}`; } return m; });
    t = t.replace(/CARGO_BUILD_JOBS=(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return `CARGO_BUILD_JOBS=${maxJobs}`; } return m; });
    t = t.replace(/CMAKE_BUILD_PARALLEL_LEVEL=(\d+)/g, (m, n) => { if (Number(n) > maxJobs) { changed = true; return `CMAKE_BUILD_PARALLEL_LEVEL=${maxJobs}`; } return m; });
    // handle $(nproc...) general
    t = t.replace(/\$\(nproc[^)]*\)/g, (m) => { changed = true; return String(maxJobs); });
    return t;
  };

  for (const c of chunks) {
    if (c.q) out += c.text;
    else out += transform(c.text);
  }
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

export function rewriteBuildOrBenchCommand(cmdLine, opts = {}) {
  const bgBuildBin = opts.bgBuildBin || path.join(os.homedir(), '.local', 'bin', 'bg-build');
  const benchRunBin = opts.benchRunBin || path.join(os.homedir(), '.local', 'bin', 'bench-run');
  const maxJobs = opts.maxJobs ?? 4;
  const env = opts.env || process.env;
  if (typeof cmdLine !== 'string') return { command: cmdLine, changed: false, reason: null };
  // cap parallelism first
  const capped = capParallelismFlags(cmdLine, maxJobs);
  let cmd = capped.command;
  let changed = capped.changed;
  const trimmed = cmd.trim();
  // never double wrap
  if (/^(.*\/)?(bg-build|bench-run)\b/.test(trimmed)) {
    return { command: cmd, changed, reason: null };
  }
  const hasMeta = /[;&|]/.test(cmd);
  const isBench = /\bhyperfine\b/.test(cmd) || /\bcargo\s+bench\b/.test(cmd) || /pytest\b.*--benchmark/.test(cmd) || /go\s+test\b.*-bench/.test(cmd);
  if (isBench && fileExistsExec(benchRunBin)) {
    const prefix = resolveCmdPrefix(benchRunBin, env);
    const wrapped = hasMeta ? `${prefix} bash -c '${cmd.replace(/'/g, "'\\''")}'` : `${prefix} ${cmd}`;
    return { command: wrapped, changed: true, reason: 'bench' };
  }
  const isHeavy = /\bcargo\s+(build|test|clippy|check)\b/.test(cmd) || /\bgradle\b/.test(cmd) || /\.\/gradlew\b/.test(cmd) ||
    /cmake\s+--build\b/.test(cmd) || /\bninja\b/.test(cmd) || /\bmake\b/.test(cmd) || /\bpytest\b/.test(cmd) ||
    /\bjest\b/.test(cmd) || /\bvitest\b/.test(cmd) || /npx\s+(jest|vitest|tsc)\b/.test(cmd) ||
    /npm\s+(test|run\s+build|run\s+test)\b/.test(cmd) || /pnpm\s+(test|build)\b/.test(cmd) ||
    /go\s+(test|build)\b/.test(cmd) || /\btsc\b/.test(cmd);
  if (isHeavy && fileExistsExec(bgBuildBin)) {
    const prefix = resolveCmdPrefix(bgBuildBin, env);
    const wrapped = hasMeta ? `${prefix} bash -c '${cmd.replace(/'/g, "'\\''")}'` : `${prefix} ${cmd}`;
    return { command: wrapped, changed: true, reason: 'build' };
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
const ANALYZED_TTL = 30 * 60 * 1000;
const DRAFTED_TTL = 15 * 60 * 1000;
const AGENT_TTL = 15 * 60 * 1000;
const DIFF_TTL = 15 * 60 * 1000;
const CODEGRAPH_TTL = 20 * 60 * 1000;
const FAILED_TTL = 5 * 60 * 1000;
const MAX_BUCKET_ENTRIES = 32;

function pruneBucket(bucket, ttlMs, now = Date.now()) {
  if (!bucket || typeof bucket !== 'object' || Array.isArray(bucket)) return {};
  const entries = Object.entries(bucket)
    .filter(([, v]) => v && typeof v === 'object' && typeof v.ts === 'number' && (now - v.ts) <= ttlMs)
    .sort((a, b) => b[1].ts - a[1].ts)
    .slice(0, MAX_BUCKET_ENTRIES);
  return Object.fromEntries(entries);
}

function prune(st) {
  const now = Date.now();
  for (const k of Object.keys(st)) {
    if (k === 'analyzedFiles' || k === 'analyzedReadLines') {
      st[k] = pruneBucket(st[k], ANALYZED_TTL, now);
    } else if (k === 'draftedFiles') {
      st[k] = pruneBucket(st[k], DRAFTED_TTL, now);
    } else if (k === 'editBatch' || k === 'editAgentEscapes') {
      st[k] = pruneBucket(st[k], AGENT_TTL, now);
    } else if (k === 'readEscapes') {
      st[k] = pruneBucket(st[k], TTL, now);
    } else if (k === 'consecutiveReads') {
      if (Array.isArray(st[k])) {
        st[k] = st[k].filter(e => e && typeof e.ts === 'number' && (now - e.ts) <= TTL).slice(-MAX_BUCKET_ENTRIES);
      } else {
        delete st[k];
      }
    } else if (k === 'freeRouterFailedAt') {
      if (typeof st[k] !== 'number' || (now - st[k]) > FAILED_TTL) delete st[k];
    } else if (k === 'lastFreeAgentAt' || k === 'lastFreeDiffAt') {
      if (typeof st[k] !== 'number' || (now - st[k]) > AGENT_TTL) delete st[k];
    } else if (k === 'lastCodegraphAt') {
      if (typeof st[k] !== 'number' || (now - st[k]) > CODEGRAPH_TTL) delete st[k];
    } else if (k === 'unguidedGrep') {
      if (!st[k] || typeof st[k].ts !== 'number' || (now - st[k].ts) > TTL) delete st[k];
    } else if (k === 'editAgentOverrides') {
      if (!st[k] || typeof st[k].ts !== 'number' || (now - st[k].ts) > AGENT_TTL) delete st[k];
    } else if (st[k] && typeof st[k] === 'object' && st[k].ts && now - st[k].ts > TTL) {
      delete st[k];
    }
  }
  return st;
}

export function recordCommandOutcome(harness, sessionId, cmd, failed) {
  updateState(harness, sessionId, (st) => {
    const key = `cmd:${cmd}`;
    const e = st[key] || { failures: 0, ts: Date.now() };
    if (failed) { e.failures = (e.failures || 0) + 1; e.ts = Date.now(); }
    else { e.failures = 0; e.ts = Date.now(); }
    st[key] = e;
  });
}

export function checkCommandLoopGuard(harness, sessionId, cmd) {
  let result = null;
  updateState(harness, sessionId, (st) => {
    const key = `cmd:${cmd}`;
    const e = st[key];
    if (e && e.failures >= 2) {
      e.failures = 0;
      e.ts = Date.now();
      st[key] = e;
      result = 'loop guard: repeated command failures';
    }
  });
  return result;
}

export function recordEditOutcome(harness, sessionId, filePath, failed) {
  updateState(harness, sessionId, (st) => {
    const key = `edit:${filePath}`;
    const e = st[key] || { failures: 0, ts: Date.now() };
    if (failed) { e.failures = (e.failures || 0) + 1; e.ts = Date.now(); }
    else { e.failures = 0; e.ts = Date.now(); }
    st[key] = e;
  });
}

export function resetEditFailures(harness, sessionId, filePath) {
  updateState(harness, sessionId, (st) => {
    const key = `edit:${filePath}`;
    if (st[key]) { st[key].failures = 0; st[key].ts = Date.now(); }
  });
}

export function checkEditLoopGuard(harness, sessionId, filePath) {
  let result = null;
  updateState(harness, sessionId, (st) => {
    const key = `edit:${filePath}`;
    const e = st[key];
    if (e && e.failures >= 2) {
      e.failures = 0; e.ts = Date.now();
      st[key] = e;
      result = 'loop guard: repeated edit failures';
    }
  });
  return result;
}

export function getAdvisoryHint(toolName, cmdOrPath, cwd, harness, sessionId) {
  let hint = null;
  withStateLock(harness, sessionId, () => {
    const st = readState(harness, sessionId);
    const hintKey = `hint:${toolName}:${cmdOrPath}`;
    if (st[hintKey]) { hint = null; return; }
    // codegraph
    try {
      const dbPath = path.join(cwd || process.cwd(), '.codegraph', 'codegraph.db');
      if (fs.existsSync(dbPath)) {
        if (toolName === 'Grep' || /\b(rg|grep)\b/.test(String(cmdOrPath))) {
          hint = 'Consider codegraph_explore / codegraph explore for repo-wide search.';
        }
      }
    } catch {}
    // git diff
    if (!hint && /\bgit\s+(diff|show)\b/.test(String(cmdOrPath)) && !/--stat|--name-only|--shortstat/.test(String(cmdOrPath))) {
      hint = 'For large diffs consider: free-router review --diff';
    }
    if (hint) {
      st[hintKey] = { ts: Date.now() };
      writeState(harness, sessionId, st);
    }
  });
  return hint;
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
  const re = /\*\*\* (?:Update|Add|Delete) File: (.+)|\*\*\* Move to: (.+)/g;
  let m;
  while ((m = re.exec(patchText)) !== null) {
    const raw = cleanPatchRawPath(m[1] || m[2] || '');
    if (!raw) continue;
    paths.push(resolveTargetPath(raw, cwd));
  }
  return paths;
}

function countTextLines(text) {
  if (typeof text !== 'string' || text.length === 0) return 0;
  const trimmed = text.endsWith('\n') ? text.slice(0, -1) : text;
  if (trimmed.length === 0) return 0;
  return trimmed.split(/\r?\n/).length;
}

function isDraftablePath(filePath) {
  const p = String(filePath || '');
  const base = path.basename(p);
  const ext = path.extname(p).toLowerCase();
  if (/(?:^|\/)(?:tests?|__tests__|spec)(?:\/|$)/i.test(p)) return true;
  if (/^test_[^/]+$/i.test(base) || /\.(?:test|spec)\.[^.]+$/i.test(base) || /_test\.[^.]+$/i.test(base)) return true;
  return new Set(['.md', '.mdx', '.rst', '.txt', '.sh', '.bash', '.zsh', '.ps1', '.json', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg']).has(ext);
}

function isTestFilePath(filePath) {
  const p = String(filePath || '');
  const base = path.basename(p);
  if (/(?:^|\/)(?:tests?|__tests__|spec)(?:\/|$)/i.test(p)) return true;
  return /^test_[^/]+$/i.test(base) || /\.(?:test|spec)\.[^.]+$/i.test(base) || /_test\.[^.]+$/i.test(base);
}

export function isFreeRouterInstalled(opts = {}) {
  if (typeof opts.freeRouterInstalled === 'boolean') return opts.freeRouterInstalled;
  const env = opts.env || process.env;
  if (env.AI_CONFIG_FORCE_FREE_ROUTER_OK === '1') return true;
  if (env.AI_CONFIG_FORCE_FREE_ROUTER_OK === '0') return false;
  const home = os.homedir();
  const binPath = opts.freeRouterBin || path.join(home, '.local', 'bin', 'free-router');
  const srvPath = opts.freeRouterServer || path.join(home, '.gemini', 'config', 'free-router', 'server.py');
  try {
    if (fs.existsSync(binPath) || fs.existsSync(srvPath)) return true;
  } catch {}
  return false;
}

export function parsePatchFileDetails(patchText, cwd = process.cwd()) {
  if (typeof patchText !== 'string' || !patchText) return [];
  const entries = [];
  let cur = null;
  for (const line of patchText.split(/\r?\n/)) {
    const addM = line.match(/^\*\*\* Add File: (.+)$/);
    if (addM) {
      if (cur) entries.push(cur);
      cur = { kind: 'add', path: resolveTargetPath(cleanPatchRawPath(addM[1]), cwd), addedLines: 0, changedLines: 0 };
      continue;
    }
    const updM = line.match(/^\*\*\* Update File: (.+)$/);
    if (updM) {
      if (cur) entries.push(cur);
      cur = { kind: 'update', path: resolveTargetPath(cleanPatchRawPath(updM[1]), cwd), addedLines: 0, changedLines: 0 };
      continue;
    }
    const delM = line.match(/^\*\*\* Delete File: (.+)$/);
    if (delM) {
      if (cur) entries.push(cur);
      cur = { kind: 'delete', path: resolveTargetPath(cleanPatchRawPath(delM[1]), cwd), addedLines: 0, changedLines: 0 };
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
    if (!cur) continue;
    if (line.startsWith('@@')) continue;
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

export function isToolResponseError(resp) {
  if (!resp) return false;
  if (typeof resp === 'string') {
    if (/^(?:error|fatal|exception|traceback|panic)\b[:\s]/im.test(resp)) return true;
    if (/\[error\]|\bexit(?:ed)?(?:\s+with)?\s+code\s+[1-9]\d*|\bHTTP\s+5\d\d\b|\bTraceback \(most recent call last\)/i.test(resp)) return true;
    if (/^\s*"(?:is_error|isError)"\s*:\s*true\b/im.test(resp)) return true;
    return false;
  }
  if (typeof resp !== 'object') return false;
  if (resp.is_error === true || resp.isError === true || resp.interrupted === true || resp.ok === false || resp.success === false) return true;
  const positiveExit = (v) =>
    (typeof v === 'number' && Number.isFinite(v) && v > 0) ||
    (typeof v === 'string' && /^\d+$/.test(v.trim()) && Number(v) > 0);
  if (positiveExit(resp.exitCode)) return true;
  if (positiveExit(resp.exit_code)) return true;
  if (typeof resp.error === 'string' && resp.error.trim().length > 0) return true;
  return false;
}

function splitAndResolveArgPaths(raw, cwd, out) {
  if (typeof raw !== 'string' || !raw.trim()) return;
  for (const part of raw.split(',')) {
    const cleaned = cleanPatchRawPath(part);
    if (!cleaned) continue;
    const resolved = resolveTargetPath(cleaned, cwd);
    if (resolved) out.push(resolved);
  }
}

function extractShellArgPaths(cmd, subcmdRe, cwd, mode = '') {
  const tokens = tokenizeShell(cmd);
  const paths = [];
  const draftMode = mode === 'draft' || (!mode && /draft/.test(String(subcmdRe || '')));
  const draftOutputFlags = new Set(['-o', '--output', '--output-file']);
  const draftSkipValueFlags = new Set([
    '-c', '--context', '-i', '--instruction', '--instruction-file',
    '-m', '--model', '--max-tokens', '-w', '--workspace', '--workdir',
    '-T', '--task', '-t', '--timeout', '--profile', '--provider',
    '--format', '-p', '--paths',
  ]);
  const analyzePathFlags = new Set(['-p', '--paths', '--path']);
  const analyzeSkipValueFlags = new Set([
    '-i', '--instruction', '--instruction-file', '-m', '--model',
    '--max-tokens', '-w', '--workspace', '--workdir', '-T', '--task',
    '-t', '--timeout', '-c', '--context', '-o', '--output',
    '--profile', '--provider', '--format',
  ]);

  let afterSub = false;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (!afterSub) {
      if (subcmdRe.test(t)) afterSub = true;
      continue;
    }
    if (t === '|' || t === ';' || t === '&' || t === '&&' || t === '||') break;
    if (!t) continue;
    if (t.startsWith('-')) {
      const eqIdx = t.indexOf('=');
      const hasEq = eqIdx > 0;
      const flag = hasEq ? t.slice(0, eqIdx) : t;
      const val = hasEq ? t.slice(eqIdx + 1) : null;
      if (draftMode) {
        if (draftOutputFlags.has(flag)) {
          if (val !== null) splitAndResolveArgPaths(val, cwd, paths);
          else if (i + 1 < tokens.length) {
            i++;
            splitAndResolveArgPaths(tokens[i], cwd, paths);
          }
          continue;
        }
        if (draftSkipValueFlags.has(flag)) {
          if (val === null && i + 1 < tokens.length) i++;
          continue;
        }
        continue;
      }
      if (analyzePathFlags.has(flag)) {
        if (val !== null) {
          splitAndResolveArgPaths(val, cwd, paths);
        } else if (i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) {
          i++;
          splitAndResolveArgPaths(tokens[i], cwd, paths);
        }
        continue;
      }
      if (analyzeSkipValueFlags.has(flag)) {
        if (val === null && i + 1 < tokens.length) i++;
        continue;
      }
      continue;
    }
    if (draftMode) continue;
    const resolved = resolveTargetPath(t, cwd);
    if (resolved) paths.push(resolved);
  }
  return paths;
}

export function recordTier0Usage(harness, sessionId, toolName, toolInput = {}, toolResponse = {}, cwd = process.cwd()) {
  const name = String(toolName || '');
  const ti = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const failed = isToolResponseError(toolResponse);
  const now = Date.now();

  updateState(harness, sessionId, (st) => {
    const isFreeMcp = name.startsWith('mcp__free-router__') ||
      ['free_analyze_files', 'free_write_draft', 'free_agent_task', 'free_ask'].includes(name);
    const isCodegraphMcp = name.startsWith('mcp__codegraph__') || name === 'codegraph_explore';

    if (isFreeMcp) {
      if (failed) {
        st.freeRouterFailedAt = now;
        return;
      }
      delete st.freeRouterFailedAt;
      const short = name.replace(/^mcp__free-router__/, '');
      if (short === 'free_analyze_files') {
        const rawPaths = Array.isArray(ti.paths) ? ti.paths : (Array.isArray(ti.files) ? ti.files : (ti.path ? [ti.path] : []));
        st.analyzedFiles = st.analyzedFiles || {};
        for (const p of rawPaths) {
          const res = resolveTargetPath(String(p || ''), cwd);
          if (res) st.analyzedFiles[res] = { ts: now };
        }
        st.analyzedFiles = pruneBucket(st.analyzedFiles, ANALYZED_TTL, now);
        st.consecutiveReads = [];
      } else if (short === 'free_write_draft') {
        const rawPath = ti.output_path ?? ti.target_path ?? ti.path ?? ti.file_path ?? '';
        const res = resolveTargetPath(String(rawPath), cwd);
        if (res) {
          st.draftedFiles = st.draftedFiles || {};
          st.draftedFiles[res] = { ts: now };
          st.draftedFiles = pruneBucket(st.draftedFiles, DRAFTED_TTL, now);
        }
        st.consecutiveReads = [];
      } else if (short === 'free_agent_task') {
        st.lastFreeAgentAt = now;
        st.editBatch = {};
        st.editAgentEscapes = {};
        delete st.editAgentOverrides;
        const rawPaths = Array.isArray(ti.paths) ? ti.paths : (Array.isArray(ti.files) ? ti.files : (Array.isArray(ti.target_files) ? ti.target_files : []));
        if (rawPaths.length) {
          st.draftedFiles = st.draftedFiles || {};
          st.analyzedFiles = st.analyzedFiles || {};
          for (const p of rawPaths) {
            const res = resolveTargetPath(String(p || ''), cwd);
            if (res) {
              st.draftedFiles[res] = { ts: now };
              st.analyzedFiles[res] = { ts: now };
            }
          }
        }
        st.consecutiveReads = [];
      } else if (short === 'free_ask') {
        st.lastFreeDiffAt = now;
        st.consecutiveReads = [];
      }
    } else if (isCodegraphMcp) {
      if (!failed) {
        st.lastCodegraphAt = now;
        delete st.unguidedGrep;
      }
    } else if (['Bash', 'shell', 'exec_command', 'shell_command'].includes(name)) {
      const cmd = String(ti.command ?? ti.cmd ?? '');
      if (/(?:^|\s|\/)free-router\s+(analyze|draft|agent|review|ask)\b/.test(cmd)) {
        if (failed) {
          st.freeRouterFailedAt = now;
          return;
        }
        delete st.freeRouterFailedAt;
        if (/\bfree-router\s+analyze\b/.test(cmd)) {
          st.analyzedFiles = st.analyzedFiles || {};
          for (const res of extractShellArgPaths(cmd, /^analyze$/, cwd, 'analyze')) {
            st.analyzedFiles[res] = { ts: now };
          }
          st.analyzedFiles = pruneBucket(st.analyzedFiles, ANALYZED_TTL, now);
          st.consecutiveReads = [];
        } else if (/\bfree-router\s+draft\b/.test(cmd)) {
          st.draftedFiles = st.draftedFiles || {};
          for (const res of extractShellArgPaths(cmd, /^draft$/, cwd, 'draft')) {
            st.draftedFiles[res] = { ts: now };
          }
          st.draftedFiles = pruneBucket(st.draftedFiles, DRAFTED_TTL, now);
          st.consecutiveReads = [];
        } else if (/\bfree-router\s+agent\b/.test(cmd)) {
          st.lastFreeAgentAt = now;
          st.editBatch = {};
          st.editAgentEscapes = {};
          delete st.editAgentOverrides;
          st.consecutiveReads = [];
        } else if (/\bfree-router\s+(?:review\b|ask\b[^;|&]*--diff(?:-range)?\b)/.test(cmd)) {
          st.lastFreeDiffAt = now;
          st.consecutiveReads = [];
        }
      } else if (/(?:^|\s|\/)codegraph\s+explore\b/.test(cmd) && !failed) {
        st.lastCodegraphAt = now;
        delete st.unguidedGrep;
      }
    }
  });
}

export function checkDelegationRead(harness, sessionId, toolInput = {}, cwd = process.cwd(), opts = {}) {
  if (!isFreeRouterInstalled(opts)) return null;
  const ti = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const rawPath = ti.file_path ?? ti.path ?? '';
  const resolved = resolveTargetPath(rawPath, cwd);
  if (!resolved) return null;

  let stat;
  try { stat = fs.statSync(resolved); } catch { return null; }
  if (!stat.isFile() || stat.size > 2 * 1024 * 1024) return null;

  let content;
  try { content = fs.readFileSync(resolved, 'utf8'); } catch { return null; }
  const totalLines = countTextLines(content);
  const fileBytes = stat.size;

  // Tiny config manifests (<= 35L and <= 1536B) are exempt from read caps and streaks.
  if (totalLines <= 35 && fileBytes <= 1536) return null;

  const limit = Number(ti.limit);
  const offset = Number(ti.offset);
  const startLine = Number(ti.StartLine ?? ti.start_line ?? ti.startLine);
  const endLine = Number(ti.EndLine ?? ti.end_line ?? ti.endLine);

  let requestedLines = totalLines;
  let isBounded = false;
  let sliceKey = 'all';
  if (Number.isFinite(endLine) && endLine > 0) {
    const s = Number.isFinite(startLine) && startLine > 0 ? startLine : 1;
    requestedLines = Math.max(1, endLine - s + 1);
    isBounded = true;
    sliceKey = `${s}-${endLine}`;
  } else if (Number.isFinite(limit) && limit > 0) {
    const s = Number.isFinite(offset) && offset >= 0 ? offset : 1;
    requestedLines = Math.min(limit, Math.max(1, totalLines));
    isBounded = true;
    sliceKey = `${s}+${limit}`;
  }

  const st = prune(readState(harness, sessionId));
  const now = Date.now();
  const hasRecentFailure = typeof st.freeRouterFailedAt === 'number';
  const isAnalyzed = Boolean(st.analyzedFiles && st.analyzedFiles[resolved]);

  const allowAndRecord = () => {
    st.consecutiveReads = Array.isArray(st.consecutiveReads) ? st.consecutiveReads : [];
    st.consecutiveReads.push({ path: resolved, unanalyzedLarge: !isAnalyzed && totalLines > 120, ts: now });
    st.consecutiveReads = st.consecutiveReads.slice(-MAX_BUCKET_ENTRIES);
    if (isAnalyzed) {
      st.analyzedReadLines = st.analyzedReadLines || {};
      const prev = st.analyzedReadLines[resolved]?.lines || 0;
      st.analyzedReadLines[resolved] = { lines: prev + requestedLines, ts: now };
      st.analyzedReadLines = pruneBucket(st.analyzedReadLines, ANALYZED_TTL, now);
    }
    writeState(harness, sessionId, st);
    return null;
  };

  if (hasRecentFailure && requestedLines <= 60) {
    return allowAndRecord();
  }

  if (!isAnalyzed) {
    if (!isBounded && totalLines > 180) {
      return `Whole-file read of ${path.basename(resolved)} has ${totalLines} lines (> 180L cap). Offload to free_analyze_files / free-router analyze first, or read a <=120L slice.`;
    }
    if (isBounded && requestedLines > 120) {
      return `Slice read of ${path.basename(resolved)} requests ${requestedLines} lines (> 120L unanalyzed cap). Offload to free_analyze_files / free-router analyze first.`;
    }
  } else {
    if (requestedLines > 160) {
      return `Slice read of analyzed ${path.basename(resolved)} requests ${requestedLines} lines (> 160L analyzed slice cap). Narrow to <=160L or ask free_analyze_files.`;
    }
    const prev = st.analyzedReadLines?.[resolved]?.lines || 0;
    if (prev + requestedLines > 500) {
      return `Cumulative reads on ${path.basename(resolved)} would reach ${prev + requestedLines} lines (> 500L cap). Ask free_analyze_files instead.`;
    }
  }

  const projected = [...(Array.isArray(st.consecutiveReads) ? st.consecutiveReads : []), {
    path: resolved,
    unanalyzedLarge: !isAnalyzed && totalLines > 120,
    ts: now,
  }];
  const distinctFiles = new Set(projected.map(e => e.path)).size;
  const distinctUnanalyzedOver120 = new Set(projected.filter(e => e.unanalyzedLarge).map(e => e.path)).size;

  if ((projected.length >= 3 && distinctFiles >= 2) || (projected.length >= 2 && distinctUnanalyzedOver120 >= 2)) {
    const escKey = `${resolved}:${sliceKey}`;
    if (isBounded && requestedLines <= 60) {
      if (st.readEscapes && st.readEscapes[escKey]) {
        delete st.readEscapes[escKey];
        return allowAndRecord();
      }
      st.readEscapes = st.readEscapes || {};
      st.readEscapes[escKey] = { ts: now };
      writeState(harness, sessionId, st);
    }
    return `Consecutive direct reads (${projected.length} calls across ${distinctFiles} distinct files). Batch file inspection with free_analyze_files / free-router analyze first.`;
  }

  return allowAndRecord();
}

export function checkDelegationWrite(harness, sessionId, toolName, toolInput = {}, cwd = process.cwd(), opts = {}) {
  if (!isFreeRouterInstalled(opts)) return null;
  const ti = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const st = prune(readState(harness, sessionId));
  if (typeof st.freeRouterFailedAt === 'number') return null;

  if (toolName === 'apply_patch') {
    const patch = ti.patch ?? ti.input ?? ti.raw ?? '';
    for (const entry of parsePatchFileDetails(patch, cwd)) {
      if (entry.kind !== 'add') continue;
      const cap = isDraftablePath(entry.path) ? 45 : 75;
      if (entry.addedLines > cap && !(st.draftedFiles && st.draftedFiles[entry.path])) {
        return `New file ${path.basename(entry.path)} via apply_patch (${entry.addedLines}L > ${cap}L cap). Offload draft to free_write_draft / free-router draft first.`;
      }
    }
    return null;
  }

  if (toolName === 'Write' || toolName === 'write_file') {
    const rawPath = ti.file_path ?? ti.path ?? '';
    const resolved = resolveTargetPath(rawPath, cwd);
    if (!resolved) return null;
    const content = ti.content ?? ti.contents ?? '';
    const lines = countTextLines(content);
    const cap = isDraftablePath(resolved) ? 45 : 75;
    if (lines > cap && !(st.draftedFiles && st.draftedFiles[resolved])) {
      return `Full-file write to ${path.basename(resolved)} (${lines}L > ${cap}L cap). Offload draft to free_write_draft / free-router draft first.`;
    }
  }
  return null;
}

export function checkDelegationEditBatch(harness, sessionId, toolName, toolInput = {}, cwd = process.cwd(), opts = {}) {
  if (!isFreeRouterInstalled(opts)) return null;
  const ti = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const st = prune(readState(harness, sessionId));
  const now = Date.now();
  const hasRecentFailure = typeof st.freeRouterFailedAt === 'number';

  const targets = [];
  if (toolName === 'apply_patch') {
    const patch = ti.patch ?? ti.input ?? ti.raw ?? '';
    for (const entry of parsePatchFileDetails(patch, cwd)) {
      if (entry.kind === 'delete') continue;
      targets.push({ path: entry.path, changedLines: entry.changedLines, ...(entry.kind === 'add' ? { isWriteOrAdd: true } : {}) });
    }
  } else if (toolName === 'MultiEdit') {
    const rawPath = ti.file_path ?? ti.path ?? '';
    const resolved = resolveTargetPath(rawPath, cwd);
    let total = 0;
    for (const ed of (Array.isArray(ti.edits) ? ti.edits : [])) {
      total += Math.max(countTextLines(ed?.old_string ?? ed?.oldText ?? ''), countTextLines(ed?.new_string ?? ed?.newText ?? ''));
    }
    if (resolved) targets.push({ path: resolved, changedLines: total });
  } else if (toolName === 'Edit' || toolName === 'edit_file' || toolName === 'NotebookEdit') {
    const rawPath = ti.file_path ?? ti.notebook_path ?? ti.path ?? '';
    const resolved = resolveTargetPath(rawPath, cwd);
    const oldL = countTextLines(ti.old_string ?? ti.oldText ?? ti.Target ?? '');
    const newL = countTextLines(ti.new_string ?? ti.newText ?? ti.Replacement ?? ti.new_source ?? '');
    if (resolved) targets.push({ path: resolved, changedLines: Math.max(oldL, newL) });
  } else if (toolName === 'Write' || toolName === 'write_file') {
    const rawPath = ti.file_path ?? ti.path ?? '';
    const resolved = resolveTargetPath(rawPath, cwd);
    if (resolved) targets.push({ path: resolved, changedLines: countTextLines(ti.content ?? ti.contents ?? ''), isWriteOrAdd: true });
  }

  for (const t of targets) {
    if (isTestFilePath(t.path) && t.changedLines > 45 && !hasRecentFailure && !(st.draftedFiles && st.draftedFiles[t.path])) {
      return `Test-file edit on ${path.basename(t.path)} (${t.changedLines}L > 45L cap). Offload test draft to free_write_draft / free-router draft first.`;
    }
  }

  const nonMicro = targets.filter(t => t.changedLines > 10 && !(t.isWriteOrAdd && st.draftedFiles && st.draftedFiles[t.path]));
  if (nonMicro.length === 0) return null;
  if (typeof st.lastFreeAgentAt === 'number' || hasRecentFailure) return null;

  const projected = { ...(st.editBatch || {}) };
  for (const t of nonMicro) {
    const prev = projected[t.path]?.lines || 0;
    projected[t.path] = { lines: prev + t.changedLines, ts: now };
  }
  const distinctFiles = Object.keys(projected).length;
  const totalLines = Object.values(projected).reduce((sum, e) => sum + (e?.lines || 0), 0);

  if ((distinctFiles >= 3 && totalLines >= 100) || (distinctFiles >= 4 && totalLines >= 80)) {
    const escKey = nonMicro.map(t => `${t.path}:${t.changedLines}`).sort().join('|');
    const overridesUsed = st.editAgentOverrides?.count || 0;
    if (st.editAgentEscapes && st.editAgentEscapes[escKey] && overridesUsed < 2) {
      delete st.editAgentEscapes[escKey];
      st.editAgentOverrides = { count: overridesUsed + 1, ts: now };
      st.editBatch = pruneBucket(projected, AGENT_TTL, now);
      writeState(harness, sessionId, st);
      return null;
    }
    if (overridesUsed < 2) {
      st.editAgentEscapes = st.editAgentEscapes || {};
      st.editAgentEscapes[escKey] = { ts: now };
      writeState(harness, sessionId, st);
    }
    return `Bulk multi-file edit (${distinctFiles} files, ${totalLines}L). Offload mechanical edits to free_agent_task / free-router agent first.`;
  }

  st.editBatch = pruneBucket(projected, AGENT_TTL, now);
  writeState(harness, sessionId, st);
  return null;
}

function checkCodegraphSearchGuard(harness, sessionId, cwd) {
  try {
    if (!fs.existsSync(path.join(cwd || process.cwd(), '.codegraph', 'codegraph.db'))) return null;
  } catch { return null; }
  const st = prune(readState(harness, sessionId));
  if (typeof st.lastCodegraphAt === 'number') return null;
  const count = st.unguidedGrep?.count || 0;
  if (count >= 1) {
    return 'CodeGraph-first policy: .codegraph/codegraph.db exists. Use codegraph_explore / codegraph explore instead of repeated unguided grep/rg.';
  }
  st.unguidedGrep = { count: 1, ts: Date.now() };
  writeState(harness, sessionId, st);
  return null;
}

export function checkDelegationGrep(harness, sessionId, toolInput = {}, cwd = process.cwd()) {
  void toolInput;
  return checkCodegraphSearchGuard(harness, sessionId, cwd);
}

export function checkDelegationShell(harness, sessionId, cmdLine, cwd = process.cwd(), opts = {}) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const trimmed = cmdLine.trim();
  if (/\|\s*(?:\S+\/)?free-router\b/.test(trimmed)) return null;
  if (/^\s*(?:\S+\/)?(?:free-router|codegraph)\b/.test(trimmed)) return null;

  if (/(?:^|(?:&&|\|\||;)\s*)(?:env\s+\S+\s+)?(?:rg|grep)\b/.test(trimmed) && !/\bgit\s+grep\b/.test(trimmed)) {
    const cgDeny = checkCodegraphSearchGuard(harness, sessionId, cwd);
    if (cgDeny) return cgDeny;
  }

  if (!isFreeRouterInstalled(opts)) return null;
  const st = prune(readState(harness, sessionId));
  const hasRecentFailure = typeof st.freeRouterFailedAt === 'number';

  // Shell large diff bypass
  const isGitDiff = /\bgit\s+(?:diff|show)\b/.test(trimmed) || /\bgit\s+log\b[^;|&]*\s(?:-p|--patch)\b/.test(trimmed);
  if (isGitDiff && !/--(?:stat|name-only|shortstat|numstat|summary)\b/.test(trimmed)) {
    if (typeof st.lastFreeDiffAt !== 'number' && !hasRecentFailure) {
      let diffLines = typeof opts.diffLineCount === 'number' ? opts.diffLineCount : null;
      if (diffLines === null) {
        const seg = trimmed.split(/[;|&]/)[0].trim();
        const toks = tokenizeShell(seg);
        if (toks[0] === 'git') {
          try {
            const out = execFileSync('git', toks.slice(1), { cwd, encoding: 'utf8', timeout: 1200, maxBuffer: 2 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
            diffLines = countTextLines(out);
          } catch {}
        }
      }
      if (typeof diffLines === 'number' && diffLines > 150) {
        return `Large git diff/show (${diffLines}L > 150L cap). Offload first-pass review to free-router review --diff or free-router ask --diff.`;
      }
    }
  }

  // Shell read bypass (cat / head / tail / sed / awk dumping >120L of >180L unanalyzed file)
  if (!/\bsed\s+-i\b/.test(trimmed)) {
    const seg = trimmed.split(/[|;&]/)[0].trim();
    const toks = tokenizeShell(seg);
    const cmd = path.basename(toks[0] || '');
    if (['cat', 'head', 'tail', 'sed', 'awk'].includes(cmd)) {
      let reqLimit = null;
      const fileCands = [];
      for (let i = 1; i < toks.length; i++) {
        const t = toks[i];
        if (cmd === 'head' || cmd === 'tail') {
          if ((t === '-n' || t === '--lines') && i + 1 < toks.length) {
            const n = Number(toks[i + 1]);
            if (Number.isFinite(n) && n > 0) reqLimit = n;
            i++;
            continue;
          }
          const shortM = t.match(/^-(\d+)$/);
          if (shortM) { reqLimit = Number(shortM[1]); continue; }
        }
        if (cmd === 'sed' && t === '-n' && i + 1 < toks.length) {
          const rangeM = toks[i + 1].match(/^(\d+),(\d+)p$/);
          if (rangeM) reqLimit = Math.max(1, Number(rangeM[2]) - Number(rangeM[1]) + 1);
          i++;
          continue;
        }
        if (cmd === 'sed' && (t === '-e' || t === '-f')) { i++; continue; }
        if (t.startsWith('-')) continue;
        if (cmd === 'awk' && fileCands.length === 0 && /[{}]/.test(t)) continue;
        fileCands.push(t);
      }
      for (const raw of fileCands) {
        const res = resolveTargetPath(raw, cwd);
        if (!res) continue;
        let stat;
        try { stat = fs.statSync(res); } catch { continue; }
        if (!stat.isFile() || stat.size > 2 * 1024 * 1024) continue;
        let content;
        try { content = fs.readFileSync(res, 'utf8'); } catch { continue; }
        const totalLines = countTextLines(content);
        if (totalLines <= 180) continue;
        if (st.analyzedFiles && st.analyzedFiles[res]) continue;
        const effectiveReq = reqLimit === null ? totalLines : reqLimit;
        if (hasRecentFailure && effectiveReq <= 60) continue;
        if (effectiveReq > 120) {
          return `Shell ${cmd} dump of unanalyzed ${path.basename(res)} (${effectiveReq}L > 120L cap, file ${totalLines}L). Use free_analyze_files / free-router analyze instead.`;
        }
      }
    }
  }

  return null;
}

export function getSubagentNudge(toolName, toolInput = {}) {
  if (toolName !== 'Agent' && toolName !== 'Task') return null;
  const ti = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const model = String(ti.model || '').trim().toLowerCase();
  if (!model || model.includes('opus')) {
    return 'Model/Tier-0 hierarchy reminder: offload bulk reads/drafts/edits to free-router, default exploratory subagents to haiku (CLAUDE_CODE_SUBAGENT_MODEL=haiku), coding subagents to sonnet, and reserve opus strictly for complex architecture, deep debugging, or security/final audits.';
  }
  return null;
}
