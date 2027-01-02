#!/usr/bin/env node
// Deterministic rule-enforcement hook for Antigravity (PreInvocation + PreToolUse + PostToolUse).
// Fail-open on unexpected hook errors; fail-closed on secret protections and session-lock safety.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';

import {
  getTelemetryPath, appendTelemetryEvent, isAuditOnlyMode,
  classifyGuardResult, applyAuditOnlyIfEnabled, summarizeTelemetry, completeHook,
} from './rule-guard-telemetry.mjs';
import { resolveSwarmWorker, createSwarmGuards } from './rule-guard-swarm.mjs';
import { readLatestContextInfo, createPreInvocationGuard } from './rule-guard-context.mjs';

const _require = createRequire(import.meta.url);
let _fastSyntaxMod = null;
const getFastSyntaxMod = () => (_fastSyntaxMod ??= _require('./fast-syntax-check.mjs'));
let _shellMod = null;
const getShellMod = () => (_shellMod ??= _require('./rule-guard-shell.mjs'));

const HOME_DIR = os.homedir();
const FAST_SYNTAX_TOOLS = new Set(['edit_file', 'write_file', 'replace_file_content', 'multi_replace_file_content', 'write_to_file']);
const FAST_SYNTAX_EXTS = new Set(['.json', '.py', '.js', '.mjs', '.cjs', '.sh', '.bash']);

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
  capParallelismFlags, checkCircuitBreakerCommand, checkDestructiveCommand,
  checkForcePushCommand, checkSecretCommand, isCircuitBreakerPath,
  isProtectedSecretPath, normalizeCommandSignature, rewriteBuildOrBenchCommand,
  getTelemetryPath, appendTelemetryEvent, isAuditOnlyMode,
  classifyGuardResult, applyAuditOnlyIfEnabled, summarizeTelemetry,
  readLatestContextInfo,
};

const ESCAPE_TTL_MS = 3 * 60 * 1000;
const LOCK_STALE_MS = 5000;
const LOCK_WAIT_MS = Number.isFinite(Number(process.env.RULE_GUARD_LOCK_WAIT_MS)) && Number(process.env.RULE_GUARD_LOCK_WAIT_MS) > 0 ? Number(process.env.RULE_GUARD_LOCK_WAIT_MS) : 600;
const CMD_FAILURE_TTL_MS = 10 * 60 * 1000;
const CMD_FAILURE_STRIKE_LIMIT = 2;
const CMD_FAILURE_MAX_ENTRIES = 32;
const STATE_PRUNE_INTERVAL_MS = 60 * 60 * 1000;
const STATE_TTL_MS = 24 * 60 * 60 * 1000;
const STATE_MAX_ENTRIES = 500;
const STATE_DIR = process.env.RULE_GUARD_STATE_DIR || path.join(os.tmpdir(), `agy-rule-guard-${process.getuid?.() ?? 'user'}`);

const readStdin = () => { try { return fs.readFileSync(0, 'utf8'); } catch { return ''; } };
const convIdOf = (payload) => payload?.conversationId || 'default';
const cwdOf = (payload) => (typeof payload?.cwd === 'string' ? payload.cwd : process.cwd());
const targetPathOf = (args = {}) => args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
const isRecent = (entry, nowMs) => Number(entry?.lastAt || 0) > 0 && nowMs - Number(entry.lastAt) <= CMD_FAILURE_TTL_MS;

function pruneByLastAt(map, nowMs, ttlMs) {
  let pruned = false;
  for (const [k, v] of Object.entries(map)) {
    const lastAt = Number(v?.lastAt || 0);
    if (!lastAt || nowMs - lastAt > ttlMs) { delete map[k]; pruned = true; }
  }
  return pruned;
}

function pruneTimestampMap(map, nowMs, ttlMs) {
  if (!map || typeof map !== 'object') return {};
  for (const [k, v] of Object.entries(map)) {
    const ts = typeof v === 'number' ? v : Number(v?.ts || 0);
    if (!ts || nowMs - ts > ttlMs) delete map[k];
  }
  return map;
}

function maybePruneStateDir(nowMs = Date.now()) {
  try {
    const stampPath = path.join(STATE_DIR, '.last-prune');
    try { if (nowMs - fs.statSync(stampPath).mtimeMs < STATE_PRUNE_INTERVAL_MS) return; } catch {}
    try { fs.writeFileSync(stampPath, `${nowMs}\n`, { mode: 0o600 }); } catch {}
    const liveJson = [];
    for (const name of fs.readdirSync(STATE_DIR)) {
      if (name === '.last-prune') continue;
      const isJson = name.endsWith('.json'), isLock = name.endsWith('.lock');
      if (!isJson && !isLock) continue;
      const fullPath = path.join(STATE_DIR, name);
      try {
        const st = fs.statSync(fullPath);
        if (!st.isFile()) continue;
        const ageMs = nowMs - st.mtimeMs;
        let staleLock = false;
        if (isLock && ageMs > LOCK_STALE_MS) {
          const pid = Number.parseInt(String(readLockInfo(fullPath)?.raw || '').split(':')[0], 10);
          staleLock = Number.isInteger(pid) && pid > 0 ? !isPidAlive(pid) : ageMs > Math.max(LOCK_STALE_MS * 20, 10 * 60_000);
        }
        if ((isJson && ageMs > STATE_TTL_MS) || staleLock) fs.unlinkSync(fullPath);
        else if (isJson) liveJson.push({ fullPath, mtimeMs: st.mtimeMs });
      } catch {}
    }
    if (liveJson.length > STATE_MAX_ENTRIES) {
      liveJson.sort((a, b) => a.mtimeMs - b.mtimeMs);
      for (const entry of liveJson.slice(0, liveJson.length - STATE_MAX_ENTRIES)) {
        try { fs.unlinkSync(entry.fullPath); } catch {}
      }
    }
  } catch {}
}

function ensureStateDir() {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    maybePruneStateDir();
  } catch {}
}

const stateFileFor = (convId) =>
  path.join(STATE_DIR, `${crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 32)}.json`);

let _sleepArr = null;
function sleepMs(ms) {
  const waitMs = Math.max(0, Math.min(Number(ms) || 0, 500));
  if (!waitMs) return;
  try { Atomics.wait((_sleepArr ??= new Int32Array(new SharedArrayBuffer(4))), 0, 0, waitMs); } catch {}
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
    return { ino: st.ino, mtimeMs: st.mtimeMs, raw: buf.subarray(0, n).toString('utf8').trim() };
  } catch {
    return null;
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch {} }
  }
}

function unlinkIfSameInode(lockPath, expectedIno) {
  try {
    const lst = fs.lstatSync(lockPath);
    if (lst.isFile() && lst.ino === expectedIno) { fs.unlinkSync(lockPath); return true; }
  } catch {}
  return false;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (err) { return err?.code === 'EPERM'; }
}

const isFreshContendingLock = (info, nowMs) => {
  const ageMs = nowMs - info.mtimeMs;
  const pid = Number(info.raw.split(':')[0]);
  return ageMs <= LOCK_STALE_MS * 2 && Number.isInteger(pid) && pid > 0 && isPidAlive(pid);
};

function acquireLock(convId) {
  ensureStateDir();
  const lockPath = `${stateFileFor(convId)}.lock`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  while (Date.now() <= deadline) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      const token = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString('hex')}`;
      let ino = null;
      try { fs.writeSync(fd, `${token}\n`); ino = fs.fstatSync(fd).ino; } finally { fs.closeSync(fd); }
      return { lockPath, token, ino };
    } catch (err) {
      if (err?.code !== 'EEXIST') return null;
      try {
        const info = readLockInfo(lockPath);
        if (!info) continue;
        if (Date.now() - info.mtimeMs > LOCK_STALE_MS) {
          if (isFreshContendingLock(info, Date.now())) {
            sleepMs(10 + Math.floor(Math.random() * 10));
            continue;
          }
          const reclaimPath = `${lockPath}.reclaim`;
          let reclaimFd = null;
          try {
            reclaimFd = fs.openSync(reclaimPath, 'wx', 0o600);
          } catch (rErr) {
            if (rErr?.code === 'EEXIST') {
              try {
                const rst = fs.lstatSync(reclaimPath);
                if (rst.isFile() && Date.now() - rst.mtimeMs > LOCK_STALE_MS) unlinkIfSameInode(reclaimPath, rst.ino);
              } catch {}
            }
          }
          if (reclaimFd !== null) {
            try {
              fs.closeSync(reclaimFd);
              const info2 = readLockInfo(lockPath);
              if (info2 && info2.ino === info.ino && info2.raw === info.raw && Date.now() - info2.mtimeMs > LOCK_STALE_MS && !isFreshContendingLock(info2, Date.now())) {
                unlinkIfSameInode(lockPath, info2.ino);
              }
            } catch {} finally {
              try { fs.unlinkSync(reclaimPath); } catch {}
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
    if (info && info.ino === lock.ino && info.raw === lock.token) unlinkIfSameInode(lock.lockPath, info.ino);
  } catch {}
}

function withSessionLock(convId, fn, onLockTimeout) {
  const lock = acquireLock(convId);
  if (!lock) {
    return typeof onLockTimeout === 'function'
      ? onLockTimeout()
      : { decision: 'deny', reason: '[rule-guard] Session state lock is busy; retry this call.' };
  }
  try { return fn(); } finally { releaseLock(lock); }
}

const STATE_ARRAY_KEYS = ['recentInheritSubagents'];
const STATE_OBJECT_KEYS = ['swarmNeonWorkers', 'cmdFailures', 'consecCmdFailure', 'editFailures', 'fileEditBursts', 'escapes', 'swarmSelfSwapEscapes', 'ctxCache'];

function loadState(convId) {
  try {
    const parsed = JSON.parse(fs.readFileSync(stateFileFor(convId), 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    for (const key of STATE_ARRAY_KEYS) if (key in parsed && !Array.isArray(parsed[key])) parsed[key] = [];
    for (const key of STATE_OBJECT_KEYS) {
      const val = parsed[key];
      if (key in parsed && (!val || typeof val !== 'object' || Array.isArray(val))) parsed[key] = {};
    }
    return parsed;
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
    if (tmp) { try { fs.unlinkSync(tmp); } catch {} }
    return false;
  }
}

export function extractCommandFailure(payload, cmdLine = '') {
  if (typeof payload?.error === 'string' && payload.error.trim().length > 0) return true;
  for (const code of [
    payload?.toolResponse?.exitCode, payload?.toolResponse?.exit_code,
    payload?.result?.exitCode, payload?.result?.exit_code,
    payload?.exitCode, payload?.exit_code,
  ]) {
    if (typeof code === 'number' && Number.isFinite(code) && code !== 0 && !(code === 1 && isBenignExitOneCommand(cmdLine))) return true;
  }
  for (const txt of [
    payload?.toolResponse?.output, payload?.toolResponse?.content,
    payload?.result?.output, payload?.result?.content,
    typeof payload?.toolResponse === 'string' ? payload.toolResponse : '',
    typeof payload?.result === 'string' ? payload.result : '',
  ]) {
    const m = typeof txt === 'string' && txt ? /Command exited with code (\d+)/i.exec(txt) : null;
    const code = m ? Number(m[1]) : 0;
    if (Number.isFinite(code) && code !== 0 && !(code === 1 && isBenignExitOneCommand(cmdLine))) return true;
  }
  return false;
}

function parseMaybeJson(val) {
  if (val && typeof val === 'object') return val;
  if (typeof val !== 'string') return {};
  try { const parsed = JSON.parse(val); return parsed && typeof parsed === 'object' ? parsed : {}; } catch { return {}; }
}

function checkTarget(payload, action) {
  const rawPath = targetPathOf(payload?.toolCall?.args);
  if (typeof rawPath !== 'string' || !rawPath.trim()) return {};
  const cwd = cwdOf(payload);
  if (isProtectedSecretPath(rawPath, cwd)) {
    return { refusal: { decision: 'deny', reason: `[rule-guard] Blocked direct ${action} of protected secret file (${path.basename(rawPath)}).` } };
  }
  if (action !== 'read' && isCircuitBreakerPath(rawPath, cwd)) {
    return {
      refusal: {
        decision: 'ask',
        reason: '[rule-guard] Circuit-breaker protection: modifying a live assistant hook or permission file requires explicit user approval. Change it in the ai-config repository and install it with `ai-config apply`, or confirm to proceed.',
      },
    };
  }
  return { file: resolveCanonicalPath(rawPath, cwd) };
}

export function handleMcpToolTracker(payload) {
  const args = payload?.toolCall?.args || {};
  if (String(args.ServerName ?? args.serverName ?? args.server ?? '').toLowerCase() !== 'free-router') return { decision: 'allow' };
  const cwd = cwdOf(payload);
  const toolArgs = parseMaybeJson(args.Arguments ?? args.arguments);
  const secret = [toolArgs.output_path, toolArgs.paths, toolArgs.context_paths].flat()
    .find((file) => typeof file === 'string' && file.trim() && isProtectedSecretPath(file, cwd));
  return secret
    ? { decision: 'deny', reason: `[rule-guard] Blocked free-router call targeting protected secret file (${path.basename(secret)}).` }
    : { decision: 'allow' };
}

export function handlePostToolUse(payload, nowMs = Date.now()) {
  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const args = payload?.toolCall?.args || {};
  const errorText = typeof payload?.error === 'string' ? payload.error.trim() : '';
  const cwd = cwdOf(payload);
  const convId = convIdOf(payload);

  if (FAST_SYNTAX_TOOLS.has(toolName)) {
    const rawTarget = targetPathOf(args);
    const isEditTool = toolName === 'edit_file' || toolName === 'replace_file_content' || toolName === 'multi_replace_file_content';
    if (isEditTool && typeof rawTarget === 'string' && rawTarget.trim()) {
      const resolved = resolveCanonicalPath(rawTarget, cwd);
      if (resolved && !/\[rule-guard\]|denied by pre-tool hook/i.test(errorText)) {
        withSessionLock(convId, () => {
          const state = loadState(convId);
          const editFails = state.editFailures && typeof state.editFailures === 'object' ? state.editFailures : {};
          const bursts = state.fileEditBursts && typeof state.fileEditBursts === 'object' ? state.fileEditBursts : {};
          pruneByLastAt(editFails, nowMs, CMD_FAILURE_TTL_MS);
          pruneByLastAt(bursts, nowMs, CMD_FAILURE_TTL_MS);
          if (errorText) {
            editFails[resolved] = { count: Number(editFails[resolved]?.count || 0) + 1, lastAt: nowMs };
          } else {
            delete editFails[resolved];
            bursts[resolved] = { count: Number(bursts[resolved]?.count || 0) + 1, lastAt: nowMs, warned: Boolean(bursts[resolved]?.warned) };
          }
          state.editFailures = editFails;
          state.fileEditBursts = bursts;
          saveState(convId, state);
        }, () => ({}));
      }
    }
    if (errorText || typeof rawTarget !== 'string' || !rawTarget.trim()) return {};
    return FAST_SYNTAX_EXTS.has(path.extname(rawTarget).toLowerCase()) ? getFastSyntaxMod().runFastSyntaxCheck(payload) : {};
  }

  if (toolName === 'run_command') {
    const cmdVal = typeof args.CommandLine === 'string' ? args.CommandLine : args.command;
    const sig = normalizeCommandSignature(typeof cmdVal === 'string' ? cmdVal : '');
    const sigKey = sig ? crypto.createHash('sha256').update(sig).digest('hex').slice(0, 16) : '';
    const failed = extractCommandFailure(payload, typeof cmdVal === 'string' ? cmdVal : '');
    if (!sigKey) return {};
    withSessionLock(convId, () => {
      const state = loadState(convId);
      const failures = state.cmdFailures && typeof state.cmdFailures === 'object' ? state.cmdFailures : {};
      let changed = pruneByLastAt(failures, nowMs, CMD_FAILURE_TTL_MS);
      if (failed) {
        failures[sigKey] = { count: Number(failures[sigKey]?.count || 0) + 1, lastAt: nowMs };
        const entries = Object.entries(failures);
        if (entries.length > CMD_FAILURE_MAX_ENTRIES) {
          entries.sort((a, b) => Number(a[1]?.lastAt || 0) - Number(b[1]?.lastAt || 0))
            .slice(0, entries.length - CMD_FAILURE_MAX_ENTRIES).forEach(([k]) => delete failures[k]);
        }
        const prevConsec = state.consecCmdFailure && typeof state.consecCmdFailure === 'object' ? state.consecCmdFailure : {};
        state.consecCmdFailure = { count: (isRecent(prevConsec, nowMs) ? Number(prevConsec.count || 0) : 0) + 1, lastAt: nowMs };
        changed = true;
      } else {
        if (Object.prototype.hasOwnProperty.call(failures, sigKey)) { delete failures[sigKey]; changed = true; }
        if (state.consecCmdFailure && Number(state.consecCmdFailure.count || 0) > 0) { state.consecCmdFailure = {}; changed = true; }
      }
      state.cmdFailures = failures;
      if (changed) saveState(convId, state);
    }, () => ({}));
  }
  return {};
}

export function handleReadGuard(payload) {
  const { file, refusal } = checkTarget(payload, 'read');
  if (!file) return refusal ?? { decision: 'allow' };
  const convId = convIdOf(payload);
  if (loadState(convId).editFailures?.[file]) {
    withSessionLock(convId, () => {
      const state = loadState(convId);
      delete state.editFailures?.[file];
      saveState(convId, state);
    }, () => undefined);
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

export const handleWriteGuard = (payload) => checkTarget(payload, 'write').refusal ?? { decision: 'allow' };

export function handleEditGuard(payload, nowMs = Date.now()) {
  const { file, refusal } = checkTarget(payload, 'edit');
  if (!file) return refusal ?? { decision: 'allow' };
  const convId = convIdOf(payload);
  const base = path.basename(file);
  return withSessionLock(convId, () => {
    const state = loadState(convId);
    const failed = state.editFailures?.[file];
    if (isRecent(failed, nowMs) && Number(failed.count || 0) >= CMD_FAILURE_STRIKE_LIMIT) {
      state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
      const escapeKey = `editLoop:${file}`;
      const insists = Boolean(state.escapes[escapeKey]);
      if (insists) { delete state.escapes[escapeKey]; delete state.editFailures[file]; }
      else state.escapes[escapeKey] = nowMs;
      saveState(convId, state);
      if (!insists) {
        return {
          decision: 'deny',
          reason: `[rule-guard] 2-strike edit-loop guard: edit_file failed ${failed.count} times in a row on ${base} without re-reading it. Call read_file on the target line range first instead of guessing targets! (Repeat once to override if already verified.)`,
        };
      }
    }
    const burst = state.fileEditBursts?.[file];
    if (isRecent(burst, nowMs) && Number(burst.count || 0) >= 8 && !burst.warned) {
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

const { handleSwarmGuard, handleInvokeSubagentGuard } = createSwarmGuards({
  loadState, saveState, withSessionLock, pruneTimestampMap, escapeTtlMs: ESCAPE_TTL_MS,
});
export { handleSwarmGuard, handleInvokeSubagentGuard };

export const handlePreInvocationGuard = createPreInvocationGuard({
  loadState, saveState, withSessionLock, resolveSwarmWorker,
});

function checkRunEscape(convId, state, escapeKey, nowMs, onEscape, reason) {
  state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
  if (state.escapes[escapeKey]) {
    delete state.escapes[escapeKey];
    onEscape();
    saveState(convId, state);
    return null;
  }
  state.escapes[escapeKey] = nowMs;
  saveState(convId, state);
  return { decision: 'deny', reason };
}

export function handleRunCommandGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const cmdKey = 'CommandLine' in args ? 'CommandLine' : 'command' in args ? 'command' : 'CommandLine';
  const cmdVal = args[cmdKey];
  if (typeof cmdVal !== 'string') return { decision: 'allow' };
  const cwd = cwdOf(payload);
  const convId = convIdOf(payload);

  const secretDeny = checkSecretCommand(cmdVal, cwd);
  if (secretDeny) return { decision: 'deny', reason: secretDeny };
  const askReason = checkForcePushCommand(cmdVal) || checkDestructiveCommand(cmdVal) || checkCircuitBreakerCommand(cmdVal, cwd);
  if (askReason) return { decision: 'ask', reason: askReason };

  const cmdSig = normalizeCommandSignature(cmdVal);
  const cmdSigKey = cmdSig ? crypto.createHash('sha256').update(cmdSig).digest('hex').slice(0, 16) : '';
  if (cmdSigKey) {
    const verdict = withSessionLock(convId, () => {
      const state = loadState(convId);
      const failures = state.cmdFailures && typeof state.cmdFailures === 'object' ? state.cmdFailures : {};
      const dirty = pruneByLastAt(failures, nowMs, CMD_FAILURE_TTL_MS);
      state.cmdFailures = failures;
      const entry = failures[cmdSigKey];
      const consec = state.consecCmdFailure && typeof state.consecCmdFailure === 'object' ? state.consecCmdFailure : {};
      const consecCount = isRecent(consec, nowMs) ? Number(consec.count || 0) : 0;
      if (entry && Number(entry.count || 0) >= CMD_FAILURE_STRIKE_LIMIT) {
        return checkRunEscape(
          convId, state, `loop2:${cmdSigKey}`, nowMs,
          () => { delete failures[cmdSigKey]; state.consecCmdFailure = {}; },
          `[rule-guard] 2-strike loop guard: this command failed ${entry.count} times in the last 10m without a passing run. STOP retrying blindly — re-read the full stacktrace and surrounding code, state a new root-cause hypothesis, or escalate to Neon before running again. (Repeat the exact command once to override if you changed the root cause.)`,
        );
      }
      if (consecCount >= 3) {
        return checkRunEscape(
          convId, state, 'loop2:consec', nowMs,
          () => { state.consecCmdFailure = {}; },
          `[rule-guard] 2-strike loop guard: ${consecCount} consecutive shell commands failed in a row without a passing run. STOP tweaking flags and retrying blindly — re-read the full error output and surrounding code, state a root-cause hypothesis, or escalate to Neon before running again. (Repeat once to override if you changed the root cause.)`,
        );
      }
      if (dirty) saveState(convId, state);
      return null;
    });
    if (verdict) return verdict;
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

const HANDLERS = {
  call_mcp_tool: handleMcpToolTracker,
  read_file: handleReadGuard, view_file: handleReadGuard,
  write_file: handleWriteGuard, write_to_file: handleWriteGuard,
  edit_file: handleEditGuard, replace_file_content: handleEditGuard, multi_replace_file_content: handleEditGuard,
  run_command: handleRunCommandGuard,
  swarm: handleSwarmGuard, invoke_subagent: handleInvokeSubagentGuard,
};

async function reminderFor(payload) {
  try {
    const nearby = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'lib', 'economy.mjs');
    const installed = path.join(HOME_DIR, '.local', 'share', 'ai-config', 'hooks-lib', 'economy.mjs');
    const { remind } = await import(pathToFileURL(fs.existsSync(nearby) ? nearby : installed).href);
    return remind('antigravity', convIdOf(payload), payload.toolCall.name, payload.toolCall.args, cwdOf(payload));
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
      answer = completeHook(eventName, payload, await handler(payload), performance.now() - started);
    }
  } catch {}
  process.stdout.write(JSON.stringify(answer));
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) main();
