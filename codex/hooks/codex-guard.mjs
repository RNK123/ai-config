#!/usr/bin/env node

import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const coreCandidates = [
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../shared/hooks-lib/guard-core.mjs'),
  path.join(os.homedir(), '.local', 'share', 'ai-config', 'hooks-lib', 'guard-core.mjs'),
];
let corePath = coreCandidates[0];
if (!fs.existsSync(corePath)) corePath = coreCandidates[1];

const core = await import(pathToFileURL(corePath).href);

const {
  isProtectedSecretPath,
  isCircuitBreakerPath,
  checkEditLoopGuard,
  checkSecretCommand,
  checkDestructiveCommand,
  checkForcePushCommand,
  checkCircuitBreakerCommand,
  checkCommandLoopGuard,
  rewriteBuildOrBenchCommand,
  applyRtkHook,
  getAdvisoryHint,
  resetEditFailures,
  recordEditOutcome,
  checkFileSyntax,
  recordCommandOutcome,
  extractPatchPaths,
  recordTier0Usage,
  checkDelegationRead,
  checkDelegationWrite,
  checkDelegationEditBatch,
  checkDelegationShell,
  checkDelegationGrep,
} = core;

const SHELL_TOOLS = new Set(['Bash', 'shell', 'exec_command', 'shell_command']);
const PATCH_TOOL = 'apply_patch';
const FILE_TOOLS = new Set(['Edit', 'Write', 'Read', 'edit_file', 'write_file', 'read_file']);
const EDIT_TOOLS = new Set(['Edit', 'Write', 'edit_file', 'write_file']);

function isShell(name) { return SHELL_TOOLS.has(name); }
function isRead(name) { return name === 'Read' || name === 'read_file'; }
function isPatch(name) { return name === PATCH_TOOL; }

function cmdKeyOf(toolInput) {
  if (tool_input_has(toolInput, 'command')) return 'command';
  if (tool_input_has(toolInput, 'cmd')) return 'cmd';
  return 'command';
}
function tool_input_has(ti, k) { return ti && Object.prototype.hasOwnProperty.call(ti, k); }

function deny(reason) {
  return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } }, exitCode: 2, stderr: reason + '\n' };
}
function ask(reason) {
  return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason } }, exitCode: 0, stderr: '' };
}

export async function handleHook(eventName, payload, opts = {}) {
  try {
    if (!payload || typeof payload !== 'object') return { stdoutObj: {}, exitCode: 0, stderr: '' };
    const toolName = payload.tool_name ?? payload.toolName ?? '';
    const toolInput = payload.tool_input ?? payload.toolInput ?? {};
    const sessionId = payload.session_id ?? payload.sessionId ?? '';
    const cwd = payload.cwd ?? process.cwd();

    if (eventName === 'PreToolUse') {
      // Read tools
      if (isRead(toolName)) {
        const p = toolInput.file_path ?? toolInput.path ?? '';
        if (isProtectedSecretPath(p, cwd)) return deny('Protected secret path');
        const readDeny = checkDelegationRead('codex', sessionId, toolInput, cwd, opts);
        if (readDeny) return deny(readDeny);
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Grep / Glob tools
      if (toolName === 'Grep' || toolName === 'Glob') {
        const p = toolInput.file_path ?? toolInput.path ?? '';
        if (p && isProtectedSecretPath(p, cwd)) return deny('Protected secret path');
        if (toolName === 'Grep') {
          const grepDeny = checkDelegationGrep('codex', sessionId, toolInput, cwd);
          if (grepDeny) return deny(grepDeny);
          const hint = getAdvisoryHint('Grep', p, cwd, 'codex', sessionId);
          if (hint) return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: hint } }, exitCode: 0, stderr: '' };
        }
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Patch tool
      if (isPatch(toolName)) {
        const patch = toolInput.patch ?? toolInput.input ?? toolInput.raw ?? '';
        const paths = extractPatchPaths(patch, cwd) || [];
        for (const p of paths) {
          if (isProtectedSecretPath(p, cwd)) return deny('Protected secret path');
          if (isCircuitBreakerPath(p, cwd)) return ask('Circuit breaker path');
          const r = checkEditLoopGuard('codex', sessionId, p);
          if (r) return deny(r);
        }
        const writeDeny = checkDelegationWrite('codex', sessionId, toolName, toolInput, cwd, opts);
        if (writeDeny) return deny(writeDeny);
        const batchDeny = checkDelegationEditBatch('codex', sessionId, toolName, toolInput, cwd, opts);
        if (batchDeny) return deny(batchDeny);
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Direct file tools (edit/write)
      if (EDIT_TOOLS.has(toolName)) {
        const raw = toolInput.file_path ?? toolInput.path ?? '';
        const resolved = path.resolve(cwd, raw);
        if (isProtectedSecretPath(resolved, cwd) || isProtectedSecretPath(raw, cwd)) return deny('Protected secret path');
        if (isCircuitBreakerPath(resolved, cwd)) return ask('Circuit breaker path');
        const r = checkEditLoopGuard('codex', sessionId, resolved);
        if (r) return deny(r);
        if (toolName === 'Write' || toolName === 'write_file') {
          const writeDeny = checkDelegationWrite('codex', sessionId, toolName, toolInput, cwd, opts);
          if (writeDeny) return deny(writeDeny);
        }
        const batchDeny = checkDelegationEditBatch('codex', sessionId, toolName, toolInput, cwd, opts);
        if (batchDeny) return deny(batchDeny);
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Shell tools
      if (isShell(toolName)) {
        const cmdKey = cmdKeyOf(toolInput);
        const cmd = toolInput[cmdKey === 'cmd' ? 'cmd' : 'command'] ?? toolInput.command ?? toolInput.cmd ?? '';

        let r;
        r = checkSecretCommand(cmd, cwd); if (r) return deny(r);
        r = checkDestructiveCommand(cmd); if (r) return deny(r);
        r = checkForcePushCommand(cmd); if (r) return ask(r);
        r = checkCircuitBreakerCommand(cmd, cwd); if (r) return ask(r);
        r = checkCommandLoopGuard('codex', sessionId, cmd); if (r) return deny(r);
        r = checkDelegationShell('codex', sessionId, cmd, cwd, opts); if (r) return deny(r);

        const rw = rewriteBuildOrBenchCommand(cmd, opts) || {};
        const step1Cmd = rw.command ?? cmd;
        const buildReason = rw.reason ?? '';

        const rtk = await applyRtkHook('codex', payload, step1Cmd, opts);
        const finalCmd = (rtk && rtk.command) ? rtk.command : step1Cmd;

        const hint = getAdvisoryHint('Bash', cmd, cwd, 'codex', sessionId);

        if (finalCmd !== cmd) {
          const updatedInput = { ...toolInput, [cmdKey]: finalCmd };
          const reasons = [buildReason, rtk?.permissionDecisionReason].filter(Boolean);
          const hookSpecificOutput = {
            hookEventName: 'PreToolUse',
            permissionDecision: rtk?.permissionDecision || 'allow',
            updatedInput,
            ...(reasons.length ? { permissionDecisionReason: reasons.join(' + ') } : {}),
            ...(hint ? { additionalContext: hint } : {}),
          };
          return { stdoutObj: { hookSpecificOutput }, exitCode: 0, stderr: '' };
        }
        if (hint) {
          return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: hint } }, exitCode: 0, stderr: '' };
        }
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      return { stdoutObj: {}, exitCode: 0, stderr: '' };
    }

    if (eventName === 'PostToolUse') {
      // Read tools
      if (isRead(toolName)) {
        const raw = toolInput.file_path ?? toolInput.path ?? '';
        const resolved = path.resolve(cwd, raw);
        resetEditFailures('codex', sessionId, resolved);
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Patch / edit / write tools
      if (isPatch(toolName) || EDIT_TOOLS.has(toolName)) {
        const tr = payload.tool_response ?? {};
        const failed = tr.is_error === true || (typeof tr.exit_code === 'number' && tr.exit_code > 0) || (typeof tr.exitCode === 'number' && tr.exitCode > 0) || (typeof tr.error === 'string' && tr.error.length > 0);
        let paths = [];
        if (isPatch(toolName)) {
          const patch = toolInput.patch ?? toolInput.input ?? toolInput.raw ?? '';
          paths = extractPatchPaths(patch, cwd) || [];
        } else {
          const raw = toolInput.file_path ?? toolInput.path ?? '';
          paths = [path.resolve(cwd, raw)];
        }
        if (failed) {
          for (const p of paths) recordEditOutcome('codex', sessionId, p, true);
          return { stdoutObj: {}, exitCode: 0, stderr: '' };
        }
        const errors = [];
        for (const p of paths) {
          recordEditOutcome('codex', sessionId, p, false);
          const e = checkFileSyntax(p);
          if (e) errors.push(e);
        }
        if (errors.length) {
          return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: errors.join('\n') } }, exitCode: 0, stderr: '' };
        }
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Shell tools
      if (isShell(toolName)) {
        const cmdKey = cmdKeyOf(toolInput);
        const cmd = toolInput[cmdKey === 'cmd' ? 'cmd' : 'command'] ?? toolInput.command ?? toolInput.cmd ?? '';
        const tr = payload.tool_response ?? {};
        const failed = tr.is_error === true || (typeof tr.exit_code === 'number' && tr.exit_code > 0) || (typeof tr.exitCode === 'number' && tr.exitCode > 0);
        recordCommandOutcome('codex', sessionId, cmd, failed);
        try { recordTier0Usage('codex', sessionId, toolName, toolInput, tr, cwd); } catch {}
        return { stdoutObj: {}, exitCode: 0, stderr: '' };
      }

      // Tier 0 MCP tools
      if (String(toolName || '').startsWith('mcp__free-router__') ||
          String(toolName || '').startsWith('mcp__codegraph__') ||
          ['free_analyze_files', 'free_write_draft', 'free_agent_task', 'free_ask', 'codegraph_explore'].includes(toolName)) {
        try { recordTier0Usage('codex', sessionId, toolName, toolInput, payload?.tool_response ?? {}, cwd); } catch {}
      }

      return { stdoutObj: {}, exitCode: 0, stderr: '' };
    }

    return { stdoutObj: {}, exitCode: 0, stderr: '' };
  } catch (e) {
    return { stdoutObj: {}, exitCode: 0, stderr: '' };
  }
}

async function main() {
  let raw = '';
  try { raw = fs.readFileSync(0, 'utf8'); } catch {}
  let payload = null;
  try { payload = raw.trim() ? JSON.parse(raw) : null; } catch { payload = null; }
  if (!payload) { process.stdout.write(JSON.stringify({}) + '\n'); process.exit(0); }
  const eventName = process.argv[2] || payload.hook_event_name || payload.hookEventName || payload.event || '';
  const res = await handleHook(eventName, payload, {});
  process.stdout.write(JSON.stringify(res.stdoutObj ?? {}) + '\n');
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exitCode ?? 0);
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) main();
