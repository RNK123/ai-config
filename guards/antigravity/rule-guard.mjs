#!/usr/bin/env node
// Deterministic, non-bypassable rule-enforcement hook for Antigravity
// (PreInvocation + PreToolUse + PostToolUse). Fail-open on unexpected hook errors (< 30 ms);
// fail-closed (deny) on secret protections and contended session-lock safety boundaries.
// What it does, before a tool runs:
//   - any file tool, and free-router calls: never touches a secret file; asks before changing live hooks or permissions.
//   - edit_file: stops after two failed edits in a row on a file that was not read again.
//   - run_command: blocks secret reads and env dumps; asks before a forced push or a destructive command; stops after
//     repeated failures; sends builds, tests and benchmarks through bg-build / bench-run with at most 4 jobs.
//   - swarm, invoke_subagent: refuses the models that cost too much and parallel "inherit"; adds the working rules to briefs.
//   - then one reminder about free models, at most every ten minutes: see guards/lib/economy.mjs.
// After a tool: counts failures, and checks the syntax of what was just written.
// Before each model turn: warns as the context grows (170K / 185K / 200K / 230K).

import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';

const _require = createRequire(import.meta.url);
let _fastSyntaxMod = null;
function getFastSyntaxMod() {
  if (!_fastSyntaxMod) _fastSyntaxMod = _require('./fast-syntax-check.mjs');
  return _fastSyntaxMod;
}
const FAST_SYNTAX_TOOLS = new Set([
  'edit_file',
  'write_file',
  'replace_file_content',
  'multi_replace_file_content',
  'write_to_file',
]);
const FAST_SYNTAX_EXTS = new Set(['.json', '.py', '.js', '.mjs', '.cjs', '.sh', '.bash']);
let _shellMod = null;
function getShellMod() {
  if (!_shellMod) _shellMod = _require('./rule-guard-shell.mjs');
  return _shellMod;
}

const HOME_DIR = os.homedir();

const capParallelismFlags = (...a) => getShellMod().capParallelismFlags(...a);
const checkCircuitBreakerCommand = (...a) => getShellMod().checkCircuitBreakerCommand(...a);
const checkDestructiveCommand = (...a) => getShellMod().checkDestructiveCommand(...a);
const checkForcePushCommand = (...a) => getShellMod().checkForcePushCommand(...a);
const checkSecretCommand = (...a) => getShellMod().checkSecretCommand(...a);
const countLinesFast = (...a) => getShellMod().countLinesFast(...a);
const isBenignExitOneCommand = (...a) => getShellMod().isBenignExitOneCommand(...a);
const isCircuitBreakerPath = (...a) => getShellMod().isCircuitBreakerPath(...a);
const isProtectedSecretPath = (...a) => getShellMod().isProtectedSecretPath(...a);
const normalizeCommandSignature = (...a) => getShellMod().normalizeCommandSignature(...a);
const resolveCanonicalPath = (...a) => getShellMod().resolveCanonicalPath(...a);
const rewriteBuildOrBenchCommand = (...a) => getShellMod().rewriteBuildOrBenchCommand(...a);

export {
  capParallelismFlags,
  checkCircuitBreakerCommand,
  checkDestructiveCommand,
  checkForcePushCommand,
  checkSecretCommand,
  isCircuitBreakerPath,
  isProtectedSecretPath,
  normalizeCommandSignature,
  rewriteBuildOrBenchCommand,
};

const HIGH_CTX_MAX_READ_LINES = 80;
// [workaround:max-neon-workers-per-swarm|added:2026-12|prune:when swarm-routing natively enforces per-model worker caps] See HARNESS_DECISIONS.md.
const MAX_NEON_WORKERS_PER_SWARM = 2;
const ESCAPE_TTL_MS = 3 * 60 * 1000;
const PARALLEL_INHERIT_WINDOW_MS = 15 * 1000;
const LOCK_STALE_MS = 5000;
const LOCK_WAIT_MS = Number.isFinite(Number(process.env.RULE_GUARD_LOCK_WAIT_MS)) && Number(process.env.RULE_GUARD_LOCK_WAIT_MS) > 0 ? Number(process.env.RULE_GUARD_LOCK_WAIT_MS) : 600;
const CMD_FAILURE_TTL_MS = 10 * 60 * 1000;
const CMD_FAILURE_STRIKE_LIMIT = 2;
const CMD_FAILURE_MAX_ENTRIES = 32;
const TELEMETRY_MAX_BYTES = 2 * 1024 * 1024;
const TELEMETRY_MAX_BACKUPS = 3;
const STATE_PRUNE_INTERVAL_MS = 60 * 60 * 1000;
const STATE_TTL_MS = 24 * 60 * 60 * 1000;
const STATE_MAX_ENTRIES = 500;
const STATE_DIR = process.env.RULE_GUARD_STATE_DIR || path.join(os.tmpdir(), `agy-rule-guard-${process.getuid?.() ?? 'user'}`);

// [workaround:forbidden-swarm-models|added:2026-12|prune:when swarm-routing policy ships in the upstream model catalog] See HARNESS_DECISIONS.md.
const FORBIDDEN_SWARM_MODEL_RE = /\b(carbon|opus)\b|helium.*xhigh|xhigh.*helium/i;
const NEON_XHIGH_RE = /\bneon\b.*xhigh|xhigh.*\bneon\b/i;
const NEON_MODEL_RE = /\bneon\b/i;
const HELIUM_LOW_RE = /helium.*low|low.*helium/i;
// [workaround:monitor-name-pin|added:2026-12|prune:when monitor workers are configured by role instead of name] See HARNESS_DECISIONS.md.
const MONITOR_NAME_RE = /^monitor(?:-|$)/;
const SWARM_WORKER_TRANSCRIPT_RE = /\(recorded on the board as #\d+\s+for\s+@/i;
const UUID_CONV_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const FREE_MODEL_RULES =
  'over 200 lines or 3+ files to read: `analyze -i "<question>" <files>`; a new file over 80 lines: `draft -o <path> -i "<spec>" -c <refs>`; ' +
  'mechanical edits in 3+ files: `agent -w "<dir>" -T "<spec>"`; a diff over 150 lines: `review --diff-range <base>..HEAD`. Check what comes back and run the tests yourself.\n';

const SWARM_BRIEF_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  `- Routine work goes to free models first, through \`~/.local/bin/free-router\`: ${FREE_MODEL_RULES}` +
  '- If `.codegraph/` exists, run `codegraph explore "<query>"` before searching by hand.\n' +
  '- Builds, tests and linters go through `~/.local/bin/bg-build` (`-j4`), benchmarks through `~/.local/bin/bench-run`.\n' +
  '- Stay under 200K tokens of context; wrap up and post when nearing 170K.';

const SUBAGENT_MCP_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  `- Routine work goes to free models first, through the \`free-router\` tools (\`free_analyze_files\`, \`free_write_draft\`, \`free_agent_task\`) or \`~/.local/bin/free-router\`: ${FREE_MODEL_RULES}` +
  '- If `.codegraph/` exists, call `codegraph_explore` before searching by hand.\n' +
  '- Builds and tests go through `~/.local/bin/bg-build` (`-j4`), benchmarks through `~/.local/bin/bench-run`.';

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function maybePruneStateDir(nowMs = Date.now()) {
  try {
    const stampPath = path.join(STATE_DIR, '.last-prune');
    try {
      const st = fs.statSync(stampPath);
      if (nowMs - st.mtimeMs < STATE_PRUNE_INTERVAL_MS) return;
    } catch {
      // no stamp yet -> run prune
    }
    try {
      fs.writeFileSync(stampPath, `${nowMs}\n`, { mode: 0o600 });
    } catch {
      // best effort stamp
    }
    const entries = fs.readdirSync(STATE_DIR);
    const liveJsonEntries = [];
    for (const name of entries) {
      if (name === '.last-prune') continue;
      const isJson = name.endsWith('.json');
      const isLock = name.endsWith('.lock');
      if (!isJson && !isLock) continue;
      const fullPath = path.join(STATE_DIR, name);
      try {
        const st = fs.statSync(fullPath);
        if (!st.isFile()) continue;
        const ageMs = nowMs - st.mtimeMs;
        const isStaleJson = isJson && ageMs > STATE_TTL_MS;
        let isStaleLock = false;
        if (isLock && ageMs > LOCK_STALE_MS) {
          const info = readLockInfo(fullPath);
          const pid = Number.parseInt(String(info?.raw || '').split(':')[0], 10);
          if (Number.isInteger(pid) && pid > 0) {
            isStaleLock = !isPidAlive(pid);
          } else {
            isStaleLock = ageMs > Math.max(LOCK_STALE_MS * 20, 10 * 60_000);
          }
        }
        if (isStaleJson || isStaleLock) {
          fs.unlinkSync(fullPath);
        } else if (isJson) {
          liveJsonEntries.push({ fullPath, mtimeMs: st.mtimeMs });
        }
      } catch {
        // ignore race / missing entry
      }
    }
    if (liveJsonEntries.length > STATE_MAX_ENTRIES) {
      liveJsonEntries.sort((a, b) => a.mtimeMs - b.mtimeMs);
      const excess = liveJsonEntries.length - STATE_MAX_ENTRIES;
      for (let i = 0; i < excess; i += 1) {
        try {
          fs.unlinkSync(liveJsonEntries[i].fullPath);
        } catch {
          // ignore unlink errors
        }
      }
    }
  } catch {
    // opportunistic pruning is fail-open
  }
}

function ensureStateDir() {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    maybePruneStateDir();
  } catch {
    // ignore
  }
}

function stateFileFor(convId) {
  const safe = crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 32);
  return path.join(STATE_DIR, `${safe}.json`);
}

let _sleepArr = null;
function sleepMs(ms) {
  const waitMs = Math.max(0, Math.min(Number(ms) || 0, 500));
  if (waitMs === 0) return;
  try {
    if (!_sleepArr) {
      _sleepArr = new Int32Array(new SharedArrayBuffer(4));
    }
    Atomics.wait(_sleepArr, 0, 0, waitMs);
  } catch {
    // Non-burning fallback when Atomics.wait is unavailable
  }
}

const LOCK_OPEN_READ_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);

function readLockInfo(lockPath) {
  let fd = null;
  try {
    fd = fs.openSync(lockPath, LOCK_OPEN_READ_FLAGS);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return null;
    const buf = Buffer.alloc(256);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    return {
      ino: st.ino,
      mtimeMs: st.mtimeMs,
      raw: buf.subarray(0, n).toString('utf8').trim(),
    };
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function unlinkIfSameInode(lockPath, expectedIno) {
  try {
    const lst = fs.lstatSync(lockPath);
    if (lst.isFile() && lst.ino === expectedIno) {
      fs.unlinkSync(lockPath);
      return true;
    }
  } catch {
    // ignore
  }
  return false;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function acquireLock(convId) {
  ensureStateDir();
  const lockPath = `${stateFileFor(convId)}.lock`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  while (Date.now() <= deadline) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      const token = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString('hex')}`;
      let ino = null;
      try {
        fs.writeSync(fd, `${token}\n`);
        ino = fs.fstatSync(fd).ino;
      } finally {
        fs.closeSync(fd);
      }
      return { lockPath, token, ino };
    } catch (err) {
      if (err?.code !== 'EEXIST') return null;
      try {
        const info = readLockInfo(lockPath);
        if (!info) continue;
        const ageMs = Date.now() - info.mtimeMs;
        if (ageMs > LOCK_STALE_MS) {
          const pid = Number(info.raw.split(':')[0]);
          const veryStale = ageMs > LOCK_STALE_MS * 2;
          if (!veryStale && Number.isInteger(pid) && pid > 0 && isPidAlive(pid)) {
            sleepMs(10 + Math.floor(Math.random() * 10));
            continue;
          }
          // Serialize stale-lock reclaim across concurrent waiters via a dedicated O_EXCL mutex
          // so two reclaimers can never race on renameSync/linkSync or unlink a freshly acquired lock.
          const reclaimPath = `${lockPath}.reclaim`;
          let reclaimFd = null;
          try {
            reclaimFd = fs.openSync(reclaimPath, 'wx', 0o600);
          } catch (rErr) {
            if (rErr?.code === 'EEXIST') {
              try {
                const rst = fs.lstatSync(reclaimPath);
                if (rst.isFile() && Date.now() - rst.mtimeMs > LOCK_STALE_MS) {
                  unlinkIfSameInode(reclaimPath, rst.ino);
                }
              } catch {
                // ignore
              }
            }
          }
          if (reclaimFd !== null) {
            try {
              fs.closeSync(reclaimFd);
              const info2 = readLockInfo(lockPath);
              if (info2) {
                const age2 = Date.now() - info2.mtimeMs;
                const pid2 = Number(info2.raw.split(':')[0]);
                const stillStale =
                  info2.ino === info.ino &&
                  info2.raw === info.raw &&
                  age2 > LOCK_STALE_MS &&
                  (age2 > LOCK_STALE_MS * 2 || !(Number.isInteger(pid2) && pid2 > 0 && isPidAlive(pid2)));
                if (stillStale) {
                  unlinkIfSameInode(lockPath, info2.ino);
                }
              }
            } catch {
              // lock already gone or replaced
            } finally {
              try {
                fs.unlinkSync(reclaimPath);
              } catch {
                // ignore
              }
            }
            continue;
          }
        }
      } catch {
        continue;
      }
      sleepMs(10 + Math.floor(Math.random() * 10));
    }
  }
  return null;
}

function releaseLock(lock) {
  if (!lock?.lockPath) return;
  try {
    const info = readLockInfo(lock.lockPath);
    if (info && info.ino === lock.ino && info.raw === lock.token) {
      unlinkIfSameInode(lock.lockPath, info.ino);
    }
  } catch {
    // ignore
  }
}

function withSessionLock(convId, fn, onLockTimeout) {
  const lock = acquireLock(convId);
  if (!lock) {
    if (typeof onLockTimeout === 'function') return onLockTimeout();
    return {
      decision: 'deny',
      reason: '[rule-guard] Session state lock is busy; retry this call.',
    };
  }
  try {
    return fn();
  } finally {
    releaseLock(lock);
  }
}

const STATE_ARRAY_KEYS = ['recentInheritSubagents'];

const STATE_OBJECT_KEYS = ['swarmNeonWorkers', 'cmdFailures', 'consecCmdFailure', 'editFailures', 'fileEditBursts', 'escapes', 'swarmSelfSwapEscapes', 'ctxCache'];

function sanitizeStateShape(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {};
  }
  for (const key of STATE_ARRAY_KEYS) {
    if (key in parsed && !Array.isArray(parsed[key])) {
      parsed[key] = [];
    }
  }
  for (const key of STATE_OBJECT_KEYS) {
    const val = parsed[key];
    if (key in parsed && (!val || typeof val !== 'object' || Array.isArray(val))) {
      parsed[key] = {};
    }
  }
  return parsed;
}

function loadState(convId) {
  try {
    const raw = fs.readFileSync(stateFileFor(convId), 'utf8');
    const parsed = JSON.parse(raw);
    return sanitizeStateShape(parsed);
  } catch {
    return {};
  }
}

function saveState(convId, state) {
  let tmp = null;
  try {
    ensureStateDir();
    const target = stateFileFor(convId);
    tmp = `${target}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    fs.renameSync(tmp, target);
    tmp = null;
    return true;
  } catch {
    if (tmp) {
      try {
        fs.unlinkSync(tmp);
      } catch {
        // ignore cleanup failure
      }
    }
    return false;
  }
}

export function getTelemetryPath() {
  if (process.env.RULE_GUARD_TELEMETRY_DISABLE === '1') return '';
  const override = process.env.RULE_GUARD_TELEMETRY_PATH;
  if (typeof override === 'string' && override.trim()) return override;
  return path.join(HOME_DIR, '.gemini', 'config', 'rule-guard-telemetry.jsonl');
}

export function appendTelemetryEvent(event) {
  try {
    const filePath = getTelemetryPath();
    if (!filePath) return;
    const line = `${JSON.stringify(event)}\n`;
    if (
      Boolean(process.env.RULE_GUARD_TELEMETRY_PATH) ||
      process.env.RULE_GUARD_TELEMETRY_FORCE_ROTATE === '1' ||
      (process.pid & 63) === 0
    ) {
      try {
        const st = fs.statSync(filePath);
        if (st.isFile() && st.size > TELEMETRY_MAX_BYTES) {
          for (let i = TELEMETRY_MAX_BACKUPS - 1; i >= 1; i -= 1) {
            try {
              fs.renameSync(`${filePath}.${i}`, `${filePath}.${i + 1}`);
            } catch {
              // backup slot may not exist yet
            }
          }
          fs.renameSync(filePath, `${filePath}.1`);
        }
      } catch {
        // no existing file yet or dir missing
      }
    }
    try {
      fs.appendFileSync(filePath, line, { mode: 0o600 });
    } catch (err) {
      if (err?.code === 'ENOENT') {
        fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
        fs.appendFileSync(filePath, line, { mode: 0o600 });
      }
    }
  } catch {
    // telemetry is fail-open and must never break a hook
  }
}

export function isAuditOnlyMode() {
  return process.env.RULE_GUARD_AUDIT_ONLY === '1' || process.env.RULE_GUARD_AUDIT_ONLY === 'true';
}

const HARD_SAFETY_PATTERNS = [
  /protected secret|secret|env dump|\/proc\/.*environ/i,
  /force push/i,
  /destructive|broad recursive permission|pipe-to-shell/i,
  /circuit-breaker/i,
  /session-lock|lock contention|failed to acquire lock|session state lock/i,
];

export function classifyGuardResult(mode, toolName, res) {
  const decision = res?.decision || (res?.injectSteps ? 'inject' : 'allow');
  const reason = String(res?.reason || '');
  const hardSafety = HARD_SAFETY_PATTERNS.some((re) => re.test(reason));
  const override = Boolean(res?.override) || /\boverride\b/i.test(reason);
  if (decision === 'allow' && !res?.injectSteps) {
    return { decision, reason, hardSafety: false, rule: 'allow', override };
  }
  const tool = String(toolName || '').toLowerCase();
  let rule = 'other';
  let subrule = '';
  if (/protected secret|\bsecret\b|env dump|\/proc\/.*environ/i.test(reason)) rule = 'secret';
  else if (/force push/i.test(reason)) rule = 'force_push';
  else if (/destructive|broad recursive permission|pipe-to-shell/i.test(reason)) rule = 'destructive';
  else if (/circuit-breaker/i.test(reason)) rule = 'circuit_breaker';
  else if (/session-lock|lock contention|failed to acquire lock|session state lock/i.test(reason)) rule = 'lock_timeout';
  else if (/2-strike|loop guard/i.test(reason)) rule = 'loop_2strike';
  else if (/free-router review|first-pass diff review|raw `git (?:diff|show)`|large diff/i.test(reason)) rule = 'large_diff';
  else if (/codegraph/i.test(reason)) rule = 'codegraph';
  else if (
    /free_analyze_files|free-router analyze|whole-file (?:read|shell read)|slice of|shell read|consecutive file reads|cumulative reads|byteoffset|large saved command|narrow.*slices/i.test(
      reason
    )
  ) {
    rule = 'read_cap';
    if (/consecutive file reads/i.test(reason)) subrule = 'consecutive';
    else if (/cumulative reads/i.test(reason)) subrule = 'cum_cap';
    else if (/narrow.*slices/i.test(reason)) subrule = 'narrow_multi';
    else subrule = 'single_cap';
  } else if (
    tool === 'write_file' ||
    tool === 'write_to_file' ||
    /free_write_draft|free-router draft|creating new file|growing newly-created stub|direct write/i.test(reason)
  ) {
    rule = 'write_cap';
  } else if (
    /edit_file|free_agent_surgical|free_agent_task|free-router agent|surgical override|distinct files/i.test(reason)
  ) {
    rule = 'edit_bulk';
  } else if (/swarm-routing|swarm|monitor workers|neon workers/i.test(reason)) {
    rule = 'swarm_guard';
  } else if (/invoke_subagent|subagent|flash_lite|parallel `invoke_subagent`/i.test(reason)) {
    rule = 'subagent_guard';
  } else if (
    mode === 'PreInvocation' ||
    res?.injectSteps ||
    /HANDOFF\.md|rollover|context (?:is|cap)|200K|230K/i.test(reason)
  ) {
    rule = 'context_cap';
  }
  return { decision, reason, hardSafety, rule, ...(subrule ? { subrule } : {}), override };
}

export function applyAuditOnlyIfEnabled(mode, toolName, res) {
  const meta = classifyGuardResult(mode, toolName, res);
  const auditOnly = isAuditOnlyMode();
  if (
    auditOnly &&
    mode === 'PreToolUse' &&
    !meta.hardSafety &&
    (meta.decision === 'deny' || meta.decision === 'ask')
  ) {
    return {
      output: { decision: 'allow' },
      meta: { ...meta, decision: 'allow', enforced: false, auditOnly: true, originalDecision: meta.decision },
    };
  }
  return { output: res, meta: { ...meta, enforced: true, auditOnly } };
}

export function extractCommandFailure(payload, cmdLine = '') {
  if (typeof payload?.error === 'string' && payload.error.trim().length > 0) return true;
  const candidateCodes = [
    payload?.toolResponse?.exitCode,
    payload?.toolResponse?.exit_code,
    payload?.result?.exitCode,
    payload?.result?.exit_code,
    payload?.exitCode,
    payload?.exit_code,
  ];
  for (const code of candidateCodes) {
    if (typeof code === 'number' && Number.isFinite(code) && code !== 0) {
      if (code === 1 && isBenignExitOneCommand(cmdLine)) continue;
      return true;
    }
  }
  const candidateTexts = [
    payload?.toolResponse?.output,
    payload?.toolResponse?.content,
    payload?.result?.output,
    payload?.result?.content,
    typeof payload?.toolResponse === 'string' ? payload.toolResponse : '',
    typeof payload?.result === 'string' ? payload.result : '',
  ];
  for (const txt of candidateTexts) {
    if (typeof txt !== 'string' || !txt) continue;
    const m = /Command exited with code (\d+)/i.exec(txt);
    if (m) {
      const code = Number(m[1]);
      if (Number.isFinite(code) && code !== 0) {
        if (code === 1 && isBenignExitOneCommand(cmdLine)) continue;
        return true;
      }
    }
  }
  return false;
}

export function summarizeTelemetry(filePath = getTelemetryPath()) {
  const summary = {
    total: 0,
    byRule: {},
    bySubrule: {},
    byDecision: {},
    auditOnlyDowngraded: 0,
    hardSafetyBlocks: 0,
    latencyMs: { p50: 0, p95: 0, max: 0 },
  };
  if (!filePath) return summary;
  let raw = '';
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return summary;
  }
  const latencies = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let ev = null;
    try {
      ev = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!ev || typeof ev !== 'object') continue;
    summary.total += 1;
    const rule = typeof ev.rule === 'string' && ev.rule ? ev.rule : 'unknown';
    summary.byRule[rule] = (summary.byRule[rule] || 0) + 1;
    if (typeof ev.subrule === 'string' && ev.subrule) { summary.bySubrule[ev.subrule] = (summary.bySubrule[ev.subrule] || 0) + 1; }
    const decision = typeof ev.decision === 'string' && ev.decision ? ev.decision : 'unknown';
    summary.byDecision[decision] = (summary.byDecision[decision] || 0) + 1;
    if (ev.audit_only === true && ev.enforced === false) summary.auditOnlyDowngraded += 1;
    if (ev.hard_safety === true) summary.hardSafetyBlocks += 1;
    const lat = Number(ev.latency_ms);
    if (Number.isFinite(lat) && lat >= 0) latencies.push(lat);
  }
  latencies.sort((a, b) => a - b);
  const percentile = (p) => {
    if (latencies.length === 0) return 0;
    const idx = Math.min(latencies.length - 1, Math.max(0, Math.ceil((p / 100) * latencies.length) - 1));
    return Number(latencies[idx].toFixed(2));
  };
  summary.latencyMs = {
    p50: percentile(50),
    p95: percentile(95),
    max: latencies.length ? Number(latencies[latencies.length - 1].toFixed(2)) : 0,
  };
  return summary;
}

function resolveSwarmWorker(state, payload, convId) {
  if (payload?.isSwarmWorker === true) {
    const dirty = state.isSwarmWorker !== true;
    state.isSwarmWorker = true;
    return { isSwarmWorker: true, dirty };
  }
  if (typeof state.isSwarmWorker === 'boolean') {
    return { isSwarmWorker: state.isSwarmWorker, dirty: false };
  }
  let tp = typeof payload?.transcriptPath === 'string' ? payload.transcriptPath.trim() : '';
  if (!tp && typeof convId === 'string' && UUID_CONV_RE.test(convId)) {
    tp = path.join(HOME_DIR, '.gemini', 'antigravity', 'brain', convId, '.system_generated', 'logs', 'transcript.jsonl');
  }
  if (!tp) return { isSwarmWorker: false, dirty: false };
  let fd = null;
  try {
    const st = fs.statSync(tp);
    if (!st.isFile() || st.size <= 0) return { isSwarmWorker: false, dirty: false };
    const len = Math.min(1024, st.size);
    const buf = Buffer.alloc(len);
    fd = fs.openSync(tp, 'r');
    fs.readSync(fd, buf, 0, len, 0);
    const matched = SWARM_WORKER_TRANSCRIPT_RE.test(buf.toString('utf8'));
    state.isSwarmWorker = matched;
    return { isSwarmWorker: matched, dirty: true };
  } catch {
    return { isSwarmWorker: false, dirty: false };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function parseMaybeJson(val) {
  if (val && typeof val === 'object') return val;
  if (typeof val !== 'string') return {};
  try {
    const parsed = JSON.parse(val);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function pruneTimestampMap(map, nowMs, ttlMs) {
  if (!map || typeof map !== 'object') return {};
  for (const [k, v] of Object.entries(map)) {
    const ts = typeof v === 'number' ? v : Number(v?.ts || 0);
    if (!ts || nowMs - ts > ttlMs) delete map[k];
  }
  return map;
}

/** The file a call targets, or the refusal it deserves when that file must not be touched. */
function checkTarget(payload, action) {
  const args = payload?.toolCall?.args || {};
  const rawPath = args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
  if (typeof rawPath !== 'string' || !rawPath.trim()) return {};
  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  if (isProtectedSecretPath(rawPath, cwd)) {
    const reason = `[rule-guard] Blocked direct ${action} of protected secret file (${path.basename(rawPath)}).`;
    return { refusal: { decision: 'deny', reason } };
  }
  if (action !== 'read' && isCircuitBreakerPath(rawPath, cwd)) {
    const reason =
      '[rule-guard] Circuit-breaker protection: modifying a live assistant hook or permission file requires explicit user approval. ' +
      'Change it in the ai-config repository and install it with `ai-config apply`, or confirm to proceed.';
    return { refusal: { decision: 'ask', reason } };
  }
  return { file: resolveCanonicalPath(rawPath, cwd) };
}

/** Free models must never receive a secret file. */
export function handleMcpToolTracker(payload) {
  const args = payload?.toolCall?.args || {};
  if (String(args.ServerName ?? args.serverName ?? args.server ?? '').toLowerCase() !== 'free-router') return { decision: 'allow' };
  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const toolArgs = parseMaybeJson(args.Arguments ?? args.arguments);
  const files = [toolArgs.output_path, toolArgs.paths, toolArgs.context_paths].flat();
  const secret = files.find((file) => typeof file === 'string' && file.trim() && isProtectedSecretPath(file, cwd));
  if (!secret) return { decision: 'allow' };
  return { decision: 'deny', reason: `[rule-guard] Blocked free-router call targeting protected secret file (${path.basename(secret)}).` };
}

export function handlePostToolUse(payload, nowMs = Date.now()) {
  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const args = payload?.toolCall?.args || {};
  const errorText = typeof payload?.error === 'string' ? payload.error.trim() : '';
  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const convId = payload?.conversationId || 'default';

  if (FAST_SYNTAX_TOOLS.has(toolName)) {
    const rawTarget = args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
    const isEditTool =
      toolName === 'edit_file' || toolName === 'replace_file_content' || toolName === 'multi_replace_file_content';
    if (isEditTool && typeof rawTarget === 'string' && rawTarget.trim()) {
      const resolved = resolveCanonicalPath(rawTarget, cwd);
      const isPolicyDenial = /\[rule-guard\]|denied by pre-tool hook/i.test(errorText);
      if (resolved && !isPolicyDenial) {
        withSessionLock(
          convId,
          () => {
            const state = loadState(convId);
            const editFails =
              state.editFailures && typeof state.editFailures === 'object' ? state.editFailures : {};
            const bursts =
              state.fileEditBursts && typeof state.fileEditBursts === 'object' ? state.fileEditBursts : {};
            for (const [k, v] of Object.entries(editFails)) {
              if (!Number(v?.lastAt || 0) || nowMs - Number(v.lastAt) > CMD_FAILURE_TTL_MS) delete editFails[k];
            }
            for (const [k, v] of Object.entries(bursts)) {
              if (!Number(v?.lastAt || 0) || nowMs - Number(v.lastAt) > CMD_FAILURE_TTL_MS) delete bursts[k];
            }
            if (errorText) {
              const prev = editFails[resolved];
              editFails[resolved] = { count: Number(prev?.count || 0) + 1, lastAt: nowMs };
            } else {
              delete editFails[resolved];
              const prevB = bursts[resolved];
              bursts[resolved] = {
                count: Number(prevB?.count || 0) + 1,
                lastAt: nowMs,
                warned: Boolean(prevB?.warned),
              };
            }
            state.editFailures = editFails;
            state.fileEditBursts = bursts;
            saveState(convId, state);
          },
          () => ({})
        );
      }
    }
    if (errorText) return {};
    if (typeof rawTarget !== 'string' || !rawTarget.trim()) return {};
    const ext = path.extname(rawTarget).toLowerCase();
    if (!FAST_SYNTAX_EXTS.has(ext)) return {};
    return getFastSyntaxMod().runFastSyntaxCheck(payload);
  }


  if (toolName === 'run_command') {
    const cmdVal = typeof args.CommandLine === 'string' ? args.CommandLine : args.command;
    const sig = normalizeCommandSignature(typeof cmdVal === 'string' ? cmdVal : '');
    const sigKey = sig ? crypto.createHash('sha256').update(sig).digest('hex').slice(0, 16) : '';
    const failed = extractCommandFailure(payload, typeof cmdVal === 'string' ? cmdVal : '');
    if (!sigKey) return {};
    withSessionLock(
      convId,
      () => {
        const state = loadState(convId);
        let dirty = false;
        const failures =
          state.cmdFailures && typeof state.cmdFailures === 'object' ? state.cmdFailures : {};
        let pruned = false;
        for (const [key, entry] of Object.entries(failures)) {
          const lastAt = Number(entry?.lastAt || 0);
          if (!lastAt || nowMs - lastAt > CMD_FAILURE_TTL_MS) {
            delete failures[key];
            pruned = true;
          }
        }
        if (sigKey) {
          if (failed) {
            const prev = failures[sigKey];
            failures[sigKey] = { count: Number(prev?.count || 0) + 1, lastAt: nowMs };
            const entries = Object.entries(failures);
            if (entries.length > CMD_FAILURE_MAX_ENTRIES) {
              entries
                .sort((a, b) => Number(a[1]?.lastAt || 0) - Number(b[1]?.lastAt || 0))
                .slice(0, entries.length - CMD_FAILURE_MAX_ENTRIES)
                .forEach(([key]) => delete failures[key]);
            }
            const prevConsec =
              state.consecCmdFailure && typeof state.consecCmdFailure === 'object' ? state.consecCmdFailure : {};
            const consecFresh =
              Number(prevConsec.lastAt || 0) > 0 && nowMs - Number(prevConsec.lastAt) <= CMD_FAILURE_TTL_MS;
            state.consecCmdFailure = {
              count: (consecFresh ? Number(prevConsec.count || 0) : 0) + 1,
              lastAt: nowMs,
            };
            dirty = true;
          } else {
            if (Object.prototype.hasOwnProperty.call(failures, sigKey)) {
              delete failures[sigKey];
              dirty = true;
            }
            if (state.consecCmdFailure && Number(state.consecCmdFailure.count || 0) > 0) {
              state.consecCmdFailure = {};
              dirty = true;
            }
          }
        }
        state.cmdFailures = failures;
        if (dirty || pruned) saveState(convId, state);
      },
      () => ({})
    );
  }

  return {};
}

export function handleReadGuard(payload) {
  const { file, refusal } = checkTarget(payload, 'read');
  if (!file) return refusal ?? { decision: 'allow' };

  // Reading the file again is what the edit-loop guard asks for.
  const convId = payload?.conversationId || 'default';
  if (loadState(convId).editFailures?.[file]) {
    withSessionLock(
      convId,
      () => {
        const state = loadState(convId);
        delete state.editFailures?.[file];
        saveState(convId, state);
      },
      () => undefined
    );
  }

  const start = Math.floor(Number(payload.toolCall.args.StartLine));
  const count = Math.floor(Number(payload.toolCall.args.EndLine));
  if (!(count > 0 && start > count)) return { decision: 'allow' };
  const total = countLinesFast(file);
  const end = total >= start ? Math.min(total, start + count - 1) : start + count - 1;
  return {
    decision: 'allow',
    overwrite: { EndLine: end },
    additionalContext: `[rule-guard] Normalized inverted StartLine/EndLine (EndLine is an absolute line number, not a line count -> ${start}-${end}).`,
  };
}

export function handleWriteGuard(payload) {
  return checkTarget(payload, 'write').refusal ?? { decision: 'allow' };
}

export function handleEditGuard(payload, nowMs = Date.now()) {
  const { file, refusal } = checkTarget(payload, 'edit');
  if (!file) return refusal ?? { decision: 'allow' };
  const convId = payload?.conversationId || 'default';
  const base = path.basename(file);
  const isRecent = (entry) => Number(entry?.lastAt || 0) > 0 && nowMs - Number(entry.lastAt) <= CMD_FAILURE_TTL_MS;

  return withSessionLock(convId, () => {
    const state = loadState(convId);
    const failed = state.editFailures?.[file];
    if (isRecent(failed) && Number(failed.count || 0) >= CMD_FAILURE_STRIKE_LIMIT) {
      state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
      const escapeKey = `editLoop:${file}`;
      const insists = Boolean(state.escapes[escapeKey]);
      if (insists) {
        delete state.escapes[escapeKey];
        delete state.editFailures[file];
      } else {
        state.escapes[escapeKey] = nowMs;
      }
      saveState(convId, state);
      if (!insists) {
        return {
          decision: 'deny',
          reason:
            `[rule-guard] 2-strike edit-loop guard: edit_file failed ${failed.count} times in a row on ${base} without re-reading it. ` +
            `Call read_file on the target line range first instead of guessing targets! (Repeat once to override if already verified.)`,
        };
      }
    }
    const burst = state.fileEditBursts?.[file];
    if (isRecent(burst) && Number(burst.count || 0) >= 8 && !burst.warned) {
      burst.warned = true;
      saveState(convId, state);
      return {
        decision: 'allow',
        additionalContext: `[rule-guard] Edit-thrash notice: ${base} has already been edited ${burst.count} times in the last 10m. Step back, batch remaining edits via Edits, and verify the root cause before more incremental patches.`,
      };
    }
    return { decision: 'allow' };
  });
}

export function handleSwarmGuard(payload) {
  const args = payload?.toolCall?.args || {};
  const action = String(args.action || '').toLowerCase();
  if (action === 'kill' || action === 'remove' || action === 'stop') {
    const convId = payload?.conversationId || 'default';
    const rawNames = [];
    if (typeof args.name === 'string' && args.name.trim()) rawNames.push(args.name.trim().toLowerCase());
    if (Array.isArray(args.names)) {
      for (const n of args.names) {
        if (typeof n === 'string' && n.trim()) rawNames.push(n.trim().toLowerCase());
      }
    }
    if (args.all === true || rawNames.length > 0) {
      withSessionLock(convId, () => {
        const state = loadState(convId);
        if (!state.swarmNeonWorkers || typeof state.swarmNeonWorkers !== 'object') return;
        let changed = false;
        if (args.all === true) {
          if (Object.keys(state.swarmNeonWorkers).length > 0) {
            state.swarmNeonWorkers = {};
            changed = true;
          }
        } else {
          for (const rn of rawNames) {
            if (Object.prototype.hasOwnProperty.call(state.swarmNeonWorkers, rn)) {
              delete state.swarmNeonWorkers[rn];
              changed = true;
            }
          }
        }
        if (changed) saveState(convId, state);
      });
    }
    return { decision: 'allow' };
  }
  if (action !== 'add' && action !== 'model') return { decision: 'allow' };

  const model = String(args.model || '');
  const targetName = String(args.name || '').trim().toLowerCase();
  if (model && FORBIDDEN_SWARM_MODEL_RE.test(model)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Model "${model}" violates swarm-routing policy (never use Carbon/Opus or Helium xHigh). ` +
        `Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
    };
  }
  const targetsWorker = action === 'add' || (action === 'model' && targetName && targetName !== 'coordinator');
  if (model && targetsWorker && NEON_XHIGH_RE.test(model)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Model "${model}" violates swarm-routing policy (Neon xHigh is coordinator-only; never assign to workers). ` +
        `Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
    };
  }

  // Guard unprompted coordinator self-downgrade/swap via swarm(action="model")
  // (Neon xHigh stays allowed for coordinator; 1-repeat override allows quota exhaustion / explicit user request)
  if (action === 'model' && model && !targetsWorker && !NEON_XHIGH_RE.test(model)) {
    const convId = payload?.conversationId || 'default';
    const nowMs = Date.now();
    const selfSwapVerdict = withSessionLock(convId, () => {
      const state = loadState(convId);
      state.swarmSelfSwapEscapes = pruneTimestampMap(state.swarmSelfSwapEscapes, nowMs, ESCAPE_TTL_MS);
      const key = model.trim().toLowerCase();
      if (state.swarmSelfSwapEscapes[key]) {
        delete state.swarmSelfSwapEscapes[key];
        saveState(convId, state);
        return null;
      }
      state.swarmSelfSwapEscapes[key] = nowMs;
      saveState(convId, state);
      return {
        decision: 'deny',
        reason:
          `[rule-guard] Blocked coordinator self-swap to "${model}": swarm-routing forbids switching your own model or reasoning level ` +
          `unless the user explicitly asked or your current model hit quota/capacity exhaustion. Keep the user's selected model. ` +
          `Only if the user explicitly requested this switch or you hit quota exhaustion, repeat this exact call once to override.`,
      };
    });
    if (selfSwapVerdict) return selfSwapVerdict;
  }

  if (action === 'model' && model && targetsWorker && targetName && !NEON_MODEL_RE.test(model)) {
    const convId = payload?.conversationId || 'default';
    withSessionLock(convId, () => {
      const state = loadState(convId);
      if (state.swarmNeonWorkers && Object.prototype.hasOwnProperty.call(state.swarmNeonWorkers, targetName)) {
        delete state.swarmNeonWorkers[targetName];
        saveState(convId, state);
      }
    });
  }

  if (action === 'add') {
    const name = targetName;
    if (MONITOR_NAME_RE.test(name) && (!model || !HELIUM_LOW_RE.test(model))) {
      return {
        decision: 'deny',
        reason:
          `[rule-guard] Worker "${name}" violates swarm-routing policy: monitor workers must be pinned strictly to "gemini-helium-low" ` +
          `(got "${model || 'default'}"). Skip monitor by default on swarms < ~60 min.`,
      };
    }

    if (model && NEON_MODEL_RE.test(model) && name && name !== 'coordinator') {
      const spawnCount =
        Array.isArray(args.tasks) && args.tasks.length > 0
          ? args.tasks.length
          : Number.isInteger(Number(args.n)) && Number(args.n) > 1
            ? Number(args.n)
            : 1;
      const spawnNames =
        spawnCount > 1 ? Array.from({ length: spawnCount }, (_, idx) => `${name}-${idx + 1}`) : [name];
      const convId = payload?.conversationId || 'default';
      const capVerdict = withSessionLock(convId, () => {
        const state = loadState(convId);
        const existing =
          state.swarmNeonWorkers && typeof state.swarmNeonWorkers === 'object' ? state.swarmNeonWorkers : {};
        const newNames = spawnNames.filter((n) => !existing[n]);
        if (Object.keys(existing).length + newNames.length > MAX_NEON_WORKERS_PER_SWARM) {
          return {
            decision: 'deny',
            reason:
              `[rule-guard] Cannot spawn Neon worker${spawnCount > 1 ? `s (${spawnNames.join(', ')})` : ` "${name}"`}: swarm already has ${Object.keys(existing).length} Neon workers` +
              `${Object.keys(existing).length > 0 ? ` (${Object.keys(existing).join(', ')})` : ''}. ` +
              `swarm-routing caps Neon workers at ${MAX_NEON_WORKERS_PER_SWARM}/swarm — use Helium (Low/Medium) instead.`,
          };
        }
        const nowTs = Date.now();
        const updated = { ...existing };
        for (const sn of spawnNames) updated[sn] = nowTs;
        state.swarmNeonWorkers = updated;
        saveState(convId, state);
        return null;
      });
      if (capVerdict) return capVerdict;
    }

    const brief = typeof args.brief === 'string' ? args.brief : '';
    if (!MONITOR_NAME_RE.test(name) && brief.trim()) {
      if (!brief.includes('[Mandatory rules')) {
        return {
          decision: 'allow',
          overwrite: {
            brief: `${brief.trimEnd()}${SWARM_BRIEF_FOOTER}`,
          },
        };
      }
    }
  }

  return { decision: 'allow' };
}

export function handleInvokeSubagentGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const listKey = ['Subagents', 'subagents'].find((key) => Array.isArray(args[key]));
  const updated = [];
  let overwrite = null;
  let inherited = 0;
  let expensive = false;

  for (const entry of listKey ? args[listKey] : [args]) {
    const item = entry && typeof entry === 'object' ? entry : {};
    const type = String(item.TypeName ?? item.typeName ?? '').toLowerCase();
    const model = String(item.Model ?? item.model ?? '').trim();
    if (FORBIDDEN_SWARM_MODEL_RE.test(model)) {
      return {
        decision: 'deny',
        reason:
          `[rule-guard] Subagent model "${model}" violates model ladder policy (never use Carbon/Opus or Helium xHigh). ` +
          `Use "flash_lite" (trivial recon), "flash" (browser / bounded mid-scope), or "inherit" (sequentially; never parallel).`,
      };
    }
    const isMedia = type === 'browser' || type === 'image-generator';
    const inherits = !isMedia && (!model || model.toLowerCase() === 'inherit');
    if (inherits) inherited += 1;
    if (inherits || (!isMedia && NEON_MODEL_RE.test(model))) expensive = true;

    const promptKey = 'prompt' in item && !('Prompt' in item) ? 'prompt' : 'Prompt';
    const prompt = typeof item[promptKey] === 'string' ? item[promptKey] : '';
    if (isMedia || type === 'research' || !prompt.trim() || /free_analyze_files|free-router/i.test(prompt)) {
      updated.push(item);
      continue;
    }
    const withRules = `${prompt.trimEnd()}${SUBAGENT_MCP_FOOTER}`;
    updated.push({ ...item, [promptKey]: withRules });
    overwrite = listKey ? { [listKey]: updated } : { [promptKey]: withRules };
  }

  const parallel = {
    decision: 'deny',
    reason:
      '[rule-guard] Blocked parallel `invoke_subagent` with Model="inherit" (GEMINI.md: "never parallel inherit"). ' +
      'Use Model="flash" / "flash_lite" for bounded parallel recon, or run inherit subagents sequentially.',
  };
  const allowed = {
    decision: 'allow',
    ...(overwrite && { overwrite }),
    ...(expensive && {
      additionalContext:
        '[rule-guard] Coordinator reminder: the main session plans, briefs, controls and verifies; workers execute. Keep routine recon, tests and boilerplate on flash_lite / flash and free-router; keep Neon / inherit for coordination, hard design or bugs, integration and the final check. ' +
        'A research subagent cannot reach free-router: explore local code with codegraph_explore and free_analyze_files instead.',
    }),
  };
  if (inherited > 1) return parallel;
  if (!inherited) return allowed;

  const convId = payload?.conversationId || 'default';
  return withSessionLock(convId, () => {
    const state = loadState(convId);
    const recent = (state.recentInheritSubagents ?? []).filter((ts) => nowMs - Number(ts) <= PARALLEL_INHERIT_WINDOW_MS);
    if (recent.length) return parallel;
    state.recentInheritSubagents = [nowMs];
    saveState(convId, state);
    return allowed;
  });
}

export function handleRunCommandGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const cmdKey = 'CommandLine' in args ? 'CommandLine' : 'command' in args ? 'command' : 'CommandLine';
  const cmdVal = args[cmdKey];
  if (typeof cmdVal !== 'string') return { decision: 'allow' };

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const convId = payload?.conversationId || 'default';

  // 1. Hard-block secret reads / env dumps (no escape hatch)
  const secretDeny = checkSecretCommand(cmdVal, cwd);
  if (secretDeny) {
    return { decision: 'deny', reason: secretDeny };
  }

  // 2. Ask before unasked force-push
  const forcePushAsk = checkForcePushCommand(cmdVal);
  if (forcePushAsk) {
    return { decision: 'ask', reason: forcePushAsk };
  }

  // 2b. Ask before destructive shell commands
  const destructiveAsk = checkDestructiveCommand(cmdVal);
  if (destructiveAsk) {
    return { decision: 'ask', reason: destructiveAsk };
  }

  // 2c. Ask before mutating live harness hook/permission files (circuit breaker)
  const circuitBreakerAsk = checkCircuitBreakerCommand(cmdVal, cwd);
  if (circuitBreakerAsk) {
    return { decision: 'ask', reason: circuitBreakerAsk };
  }

  // 2d. 2-strike repeated command failure loop guard
  const cmdSig = normalizeCommandSignature(cmdVal);
  const cmdSigKey = cmdSig ? crypto.createHash('sha256').update(cmdSig).digest('hex').slice(0, 16) : '';
  if (cmdSigKey) {
    const loopGuardVerdict = withSessionLock(convId, () => {
      const state = loadState(convId);
      const failures =
        state.cmdFailures && typeof state.cmdFailures === 'object' ? state.cmdFailures : {};
      let dirty = false;
      for (const [key, entry] of Object.entries(failures)) {
        const lastAt = Number(entry?.lastAt || 0);
        if (!lastAt || nowMs - lastAt > CMD_FAILURE_TTL_MS) {
          delete failures[key];
          dirty = true;
        }
      }
      state.cmdFailures = failures;
      const entry = failures[cmdSigKey];
      const consec =
        state.consecCmdFailure && typeof state.consecCmdFailure === 'object' ? state.consecCmdFailure : {};
      const consecFresh = Number(consec.lastAt || 0) > 0 && nowMs - Number(consec.lastAt) <= CMD_FAILURE_TTL_MS;
      const consecCount = consecFresh ? Number(consec.count || 0) : 0;
      if (entry && Number(entry.count || 0) >= CMD_FAILURE_STRIKE_LIMIT) {
        state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
        const escapeKey = `loop2:${cmdSigKey}`;
        if (state.escapes[escapeKey]) {
          delete state.escapes[escapeKey];
          delete failures[cmdSigKey];
          state.consecCmdFailure = {};
          saveState(convId, state);
          return null;
        }
        state.escapes[escapeKey] = nowMs;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            `[rule-guard] 2-strike loop guard: this command failed ${entry.count} times in the last 10m without a passing run. ` +
            `STOP retrying blindly — re-read the full stacktrace and surrounding code, state a new root-cause hypothesis, ` +
            `or escalate to Neon before running again. (Repeat the exact command once to override if you changed the root cause.)`,
        };
      }
      if (consecCount >= 3) {
        state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
        const escapeKey = 'loop2:consec';
        if (state.escapes[escapeKey]) {
          delete state.escapes[escapeKey];
          state.consecCmdFailure = {};
          saveState(convId, state);
          return null;
        }
        state.escapes[escapeKey] = nowMs;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            `[rule-guard] 2-strike loop guard: ${consecCount} consecutive shell commands failed in a row without a passing run. ` +
            `STOP tweaking flags and retrying blindly — re-read the full error output and surrounding code, state a root-cause hypothesis, ` +
            `or escalate to Neon before running again. (Repeat once to override if you changed the root cause.)`,
        };
      }
      if (dirty) saveState(convId, state);
      return null;
    });
    if (loopGuardVerdict) return loopGuardVerdict;
  }

  const rewritten = rewriteBuildOrBenchCommand(cmdVal);
  if (rewritten && rewritten !== cmdVal) {
    return {
      decision: 'allow',
      reason: '[rule-guard] Wrapped build/test/bench command for exclusive resource lock & parallelism cap.',
      overwrite: { [cmdKey]: rewritten },
    };
  }
  return { decision: 'allow' };
}

const COMPACTED_INPUT_TAG = '<CONTEXT_' + 'SUMMARY>';
const COMPACTION_TYPES = new Set([
  'COMPACT',
  'COMPACTION',
  'CONTEXT_COMPACT',
  'CONTEXT_COMPACTION',
  'CORTEX_STEP_TYPE_COMPACT',
  'CORTEX_STEP_TYPE_COMPACTION',
]);

function readLatestContextInfoWithCache(transcriptPath, cache = null) {
  if (!transcriptPath || typeof transcriptPath !== 'string') {
    return { tokens: null, compacted: false, cached: false };
  }
  try {
    const st = fs.statSync(transcriptPath);
    if (!st.isFile() || st.size === 0) return { tokens: null, compacted: false, cached: false };
    if (
      cache &&
      cache.path === transcriptPath &&
      cache.size === st.size &&
      cache.mtimeMs === st.mtimeMs
    ) {
      return {
        tokens: cache.tokens ?? null,
        compacted: Boolean(cache.compacted),
        cached: true,
      };
    }
    const statMeta = { path: transcriptPath, size: st.size, mtimeMs: st.mtimeMs };
    const readSize = Math.min(st.size, 131072);
    const fd = fs.openSync(transcriptPath, 'r');
    try {
      const buf = Buffer.allocUnsafe(readSize);
      const n = fs.readSync(fd, buf, 0, readSize, st.size - readSize);
      const lines = buf.toString('utf8', 0, n).split('\n');
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        const line = lines[i].trim();
        if (!line || !line.startsWith('{')) continue;
        const hasTokens = line.includes('"input_tokens"');
        const maybeCompact = line.includes('COMPACT') || line.includes(COMPACTED_INPUT_TAG);
        if (!hasTokens && !maybeCompact) continue;
        try {
          const obj = JSON.parse(line);
          const rawType = String(obj.type ?? obj.stepType ?? obj.step_type ?? '').toUpperCase();
          if (
            COMPACTION_TYPES.has(rawType) ||
            (rawType === 'USER_INPUT' && String(obj.content ?? '').includes(COMPACTED_INPUT_TAG))
          ) {
            return { tokens: 0, compacted: true, cached: false, stat: statMeta };
          }
          if (!hasTokens) continue;
          const inp = Number(obj.input_tokens || 0);
          const cr = Number(obj.cache_read_tokens || 0);
          if (inp + cr > 0) {
            return { tokens: inp + cr, compacted: false, cached: false, stat: statMeta };
          }
        } catch {
          // ignore partial leading line
        }
      }
    } finally {
      fs.closeSync(fd);
    }
    return { tokens: null, compacted: false, cached: false, stat: statMeta };
  } catch {
    return { tokens: null, compacted: false, cached: false };
  }
}

export function readLatestContextInfo(transcriptPath) {
  const { tokens, compacted } = readLatestContextInfoWithCache(transcriptPath, null);
  return { tokens, compacted };
}

export function handlePreInvocationGuard(payload) {
  const rawUserInput = typeof payload?.lastUserInput === 'string' ? payload.lastUserInput.trim() : '';
  const transcriptPath = payload?.transcriptPath || '';
  const convId = payload?.conversationId || transcriptPath || 'default';
  if (/^\/compact\b/i.test(rawUserInput)) {
    return withSessionLock(convId, () => {
      const state = loadState(convId);
      if ((state.lastCtxTokens || 0) !== 0 || (state.lastCtxBucket || 0) !== 0 || state.ctxCache) {
        state.lastCtxTokens = 0;
        state.lastCtxBucket = 0;
        state.ctxCache = null;
        saveState(convId, state);
      }
      return {};
    });
  }

  return withSessionLock(convId, () => {
    const state = loadState(convId);
    let stateDirty = resolveSwarmWorker(state, payload, convId).dirty;
    const ctxInfo = readLatestContextInfoWithCache(transcriptPath, state.ctxCache || null);
    const { tokens: totalCtx, compacted } = ctxInfo;
    if (!ctxInfo.cached && ctxInfo.stat) {
      state.ctxCache = {
        path: ctxInfo.stat.path,
        size: ctxInfo.stat.size,
        mtimeMs: ctxInfo.stat.mtimeMs,
        tokens: totalCtx,
        compacted,
      };
      stateDirty = true;
    }

    if (compacted) {
      if ((state.lastCtxTokens || 0) !== 0 || (state.lastCtxBucket || 0) !== 0 || stateDirty) {
        state.lastCtxTokens = 0;
        state.lastCtxBucket = 0;
        saveState(convId, state);
      }
      return {};
    }

    // No token-bearing step found in tail window (e.g. large tool outputs or missing file):
    // preserve last known context state instead of false-resetting warnings/read-caps.
    if (totalCtx === null) {
      if (stateDirty) saveState(convId, state);
      return {};
    }

    if (totalCtx > 0 && state.lastCtxTokens !== totalCtx) {
      state.lastCtxTokens = totalCtx;
      stateDirty = true;
    }

    if (totalCtx < 170_000) {
      if ((state.lastCtxBucket || 0) > 0) {
        state.lastCtxBucket = 0;
        stateDirty = true;
      }
      if (stateDirty) saveState(convId, state);
      return {};
    }

    const bucket =
      totalCtx >= 230_000 ? 230 : totalCtx >= 200_000 ? 200 : totalCtx >= 185_000 ? 185 : 170;
    if ((state.lastCtxBucket || 0) >= bucket) {
      if (stateDirty) saveState(convId, state);
      return {};
    }

    state.lastCtxBucket = bucket;
    saveState(convId, state);

    const kLabel = `${Math.round(totalCtx / 1000)}K`;
    const urgency =
      bucket >= 230
        ? `MID-TURN CONTEXT HARD CAP REACHED (${kLabel} >= 230K agy-guard mid-turn cap). STOP all tool expansion NOW (read cap ${HIGH_CTX_MAX_READ_LINES}L). ` +
          `If /swarm worker or subagent: return immediately. If main session: update <project>/HANDOFF.md (< 40L covering Done, Current state, Uncertainties/Dead ends, Next), run \`agy-guard rollover --archive --prompt "<next step>"\`, reply with the new thread link and STOP (or tell the user to run /compact).`
        : bucket >= 200
          ? `CONTEXT CAP REACHED (${kLabel} >= 200K hard limit; mid-turn cap 230K). Stop expanding context immediately: do NOT read new large files or dump verbose logs (read cap tightened to ${HIGH_CTX_MAX_READ_LINES}L). ` +
            `If you are a /swarm worker or subagent: do NOT run agy-guard rollover; finish your current edit/check and report back NOW. ` +
            `If you are a main session: if the task is DONE (or <= 3-5 turns from finishing), finish and reply directly (update HANDOFF.md; do NOT spawn an empty rollover thread just to wait). ` +
            `Only if substantial work remains: (1) update <project>/HANDOFF.md (< 40 lines: Done, Current state, Uncertainties/Dead ends, Next), ` +
            `(2) run \`agy-guard rollover --archive --prompt "<concise next step from HANDOFF.md>"\` via run_command, ` +
            `(3) reply with the clickable \`[Ouvrir le nouveau fil](conversation://<new-id>)\` link + brief summary and STOP (no further tool calls). If rollover fails, tell the user to run /compact.`
          : bucket >= 185
            ? `Context is at ${kLabel} / 200K (read cap tightened to ${HIGH_CTX_MAX_READ_LINES}L). Offload analysis/new files to free-router, stop exploratory reads, and wrap up this milestone before 200K.`
            : `Context is approaching the 200K hard limit (${kLabel} / 200K). Use ${state.isSwarmWorker ? '`free-router analyze -i "<q>" <files>` / `free-router draft`' : '`free_analyze_files` / `free_write_draft`'} instead of large reads/writes, bound outputs, and plan to wrap up before 200K.`;

    return {
      injectSteps: [
        {
          systemMessage: {
            systemMessage: `[rule-guard] ${urgency}`,
          },
        },
      ],
    };
  }, () => ({}));
}

function buildTelemetryEvent({
  eventName,
  payload,
  decision,
  enforced,
  auditOnly,
  rule,
  subrule,
  latencyMs,
  override,
  hardSafety,
}) {
  const convId = payload?.conversationId || 'default';
  return {
    schema: 'atif-hook-v1',
    ts: new Date().toISOString(),
    conv_id: crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 16),
    hook: eventName,
    tool: String(payload?.toolCall?.name || '').toLowerCase(),
    decision,
    enforced: Boolean(enforced),
    audit_only: Boolean(auditOnly),
    rule,
    ...(subrule ? { subrule } : {}),
    latency_ms: Number(Number(latencyMs).toFixed(2)),
    override: Boolean(override),
    hard_safety: Boolean(hardSafety),
  };
}

function completeHook(eventName, payload, res, latencyMs) {
  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const { output, meta } = applyAuditOnlyIfEnabled(eventName, toolName, res);
  appendTelemetryEvent(
    buildTelemetryEvent({
      eventName,
      payload,
      decision: meta.decision,
      enforced: meta.enforced,
      auditOnly: meta.auditOnly,
      rule: meta.rule,
      subrule: meta.subrule,
      latencyMs,
      override: meta.override,
      hardSafety: meta.hardSafety,
    })
  );
  return output;
}

const HANDLERS = {
  call_mcp_tool: handleMcpToolTracker,
  read_file: handleReadGuard,
  view_file: handleReadGuard,
  write_file: handleWriteGuard,
  write_to_file: handleWriteGuard,
  edit_file: handleEditGuard,
  replace_file_content: handleEditGuard,
  multi_replace_file_content: handleEditGuard,
  run_command: handleRunCommandGuard,
  swarm: handleSwarmGuard,
  invoke_subagent: handleInvokeSubagentGuard,
};

/** The reminder about free models shared by every assistant: see guards/lib/economy.mjs. */
async function reminderFor(payload) {
  try {
    const nearby = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'lib', 'economy.mjs');
    const installed = path.join(HOME_DIR, '.local', 'share', 'ai-config', 'hooks-lib', 'economy.mjs');
    const { remind } = await import(pathToFileURL(fs.existsSync(nearby) ? nearby : installed).href);
    const cwd = typeof payload.cwd === 'string' ? payload.cwd : process.cwd();
    return remind('antigravity', payload.conversationId || 'default', payload.toolCall.name, payload.toolCall.args, cwd);
  } catch {
    return null;
  }
}

export async function handlePreToolUse(payload) {
  const handler = HANDLERS[String(payload?.toolCall?.name || '').toLowerCase()];
  if (!handler) return { decision: 'allow' };
  const res = handler(payload);
  if (res.decision !== 'allow') return res;
  const reminder = await reminderFor(payload);
  return reminder ? { decision: 'deny', reason: `[rule-guard] ${reminder}` } : res;
}

async function main() {
  const mode = process.argv[2] || '';
  if (mode === 'stats') {
    process.stdout.write(JSON.stringify(summarizeTelemetry(), null, 2) + '\n');
    return;
  }
  let answer = mode === 'PreToolUse' ? { decision: 'allow' } : {};
  try {
    const payload = JSON.parse(readStdin());
    const eventName = mode || payload.hookEventName || '';
    const handler = { PreInvocation: handlePreInvocationGuard, PreToolUse: handlePreToolUse, PostToolUse: handlePostToolUse }[eventName];
    if (handler) {
      const started = performance.now();
      const res = await handler(payload);
      answer = completeHook(eventName, payload, res, performance.now() - started);
    }
  } catch {
    // A guard that breaks must never block the assistant.
  }
  process.stdout.write(JSON.stringify(answer));
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
