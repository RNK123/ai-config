#!/usr/bin/env node
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const coreCandidates = [
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../shared/hooks-lib/guard-core.mjs'),
  path.join(os.homedir(), '.local', 'share', 'ai-config', 'hooks-lib', 'guard-core.mjs'),
];
let corePath = coreCandidates.find(p => fs.existsSync(p)) || coreCandidates[0];
const core = await import(pathToFileURL(corePath).href);

const {
  isProtectedSecretPath,
  getAdvisoryHint,
  isCircuitBreakerPath,
  checkEditLoopGuard,
  checkSecretCommand,
  checkDestructiveCommand,
  checkForcePushCommand,
  checkCircuitBreakerCommand,
  checkCommandLoopGuard,
  rewriteBuildOrBenchCommand,
  applyRtkHook,
  resetEditFailures,
  recordEditOutcome,
  checkFileSyntax,
  recordCommandOutcome,
  recordTier0Usage,
  checkDelegationRead,
  checkDelegationWrite,
  checkDelegationEditBatch,
  checkDelegationShell,
  checkDelegationGrep,
  getSubagentNudge,
} = core;

function deny(reason) {
  return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } }, exitCode: 0, stderr: '' };
}
function ask(reason) {
  return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason } }, exitCode: 0, stderr: '' };
}

export async function handleHook(eventName, payload, opts = {}) {
  const toolName = payload?.tool_name;
  const toolInput = payload?.tool_input || {};
  const cwd = payload?.cwd || process.cwd();
  const sessionId = payload?.session_id || 'default';

  if (eventName === 'PreToolUse') {
    if (toolName === 'Read' || toolName === 'Grep' || toolName === 'Glob') {
      const fp = toolInput.file_path ?? toolInput.path;
      if (fp && isProtectedSecretPath(fp, cwd)) return deny(`Protected secret path: ${fp}`);
      if (toolName === 'Read') {
        const readDeny = checkDelegationRead('claude', sessionId, toolInput, cwd, opts);
        if (readDeny) return deny(readDeny);
      }
      if (toolName === 'Grep') {
        const grepDeny = checkDelegationGrep('claude', sessionId, toolInput, cwd);
        if (grepDeny) return deny(grepDeny);
        const hint = getAdvisoryHint('Grep', fp, cwd, 'claude', sessionId);
        if (hint) return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: hint } }, exitCode: 0, stderr: '' };
      }
    }
    if (toolName === 'Agent' || toolName === 'Task') {
      const nudge = getSubagentNudge(toolName, toolInput);
      if (nudge) return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: nudge } }, exitCode: 0, stderr: '' };
    }
    if (['Edit', 'Write', 'MultiEdit', 'NotebookEdit'].includes(toolName)) {
      const raw = toolInput.file_path ?? toolInput.notebook_path ?? toolInput.path ?? '';
      const resolved = raw ? path.resolve(cwd, raw) : '';
      if (raw && (isProtectedSecretPath(resolved, cwd) || isProtectedSecretPath(raw, cwd))) return deny(`Protected secret path: ${raw}`);
      if (resolved && isCircuitBreakerPath(resolved, cwd)) return ask(`Circuit breaker path: ${raw}`);
      const guard = checkEditLoopGuard('claude', sessionId, resolved);
      if (guard) return deny(guard);
      if (toolName === 'Write') {
        const writeDeny = checkDelegationWrite('claude', sessionId, toolName, toolInput, cwd, opts);
        if (writeDeny) return deny(writeDeny);
      }
      const batchDeny = checkDelegationEditBatch('claude', sessionId, toolName, toolInput, cwd, opts);
      if (batchDeny) return deny(batchDeny);
    }
    if (toolName === 'Bash') {
      const cmd = toolInput.command ?? '';
      let r;
      r = checkSecretCommand(cmd, cwd); if (r) return deny(r);
      r = checkDestructiveCommand(cmd); if (r) return deny(r);
      r = checkForcePushCommand(cmd); if (r) return ask(r);
      r = checkCircuitBreakerCommand(cmd, cwd); if (r) return ask(r);
      r = checkCommandLoopGuard('claude', sessionId, cmd); if (r) return deny(r);
      r = checkDelegationShell('claude', sessionId, cmd, cwd, opts); if (r) return deny(r);
      const { command: step1Cmd, reason: buildReason } = rewriteBuildOrBenchCommand(cmd, opts) || { command: cmd, changed: false, reason: '' };
      let finalCmd = step1Cmd;
      let rtkResult = null;
      try { rtkResult = await applyRtkHook('claude', payload, step1Cmd, opts); } catch {}
      if (rtkResult && rtkResult.command) finalCmd = rtkResult.command;
      const hint = getAdvisoryHint('Bash', cmd, cwd, 'claude', sessionId);
      if (finalCmd !== cmd || hint) {
        const hookSpecificOutput = { hookEventName: 'PreToolUse' };
        const reasons = [buildReason, rtkResult?.permissionDecisionReason].filter(Boolean);
        if (finalCmd !== cmd) {
          hookSpecificOutput.updatedInput = { ...toolInput, command: finalCmd };
          if (reasons.length) hookSpecificOutput.permissionDecisionReason = reasons.join(' + ');
          if (rtkResult && rtkResult.permissionDecision) hookSpecificOutput.permissionDecision = rtkResult.permissionDecision;
        }
        if (hint) hookSpecificOutput.additionalContext = hint;
        return { stdoutObj: { hookSpecificOutput }, exitCode: 0, stderr: '' };
      }
    }
  }

  if (eventName === 'PostToolUse') {
    if (toolName === 'Read') {
      const raw = toolInput.file_path ?? toolInput.path ?? '';
      const resolved = raw ? path.resolve(cwd, raw) : '';
      try { resetEditFailures('claude', sessionId, resolved); } catch {}
    }
    if (['Edit', 'Write', 'MultiEdit'].includes(toolName)) {
      const raw = toolInput.file_path ?? toolInput.notebook_path ?? toolInput.path ?? '';
      const resolved = raw ? path.resolve(cwd, raw) : '';
      const resp = payload?.tool_response;
      let failed = false;
      if (resp && (resp.is_error === true || (typeof resp.error === 'string' && resp.error))) failed = true;
      if (!failed && typeof resp === 'string' && /error|failed|not found/i.test(resp)) failed = true;
      try { recordEditOutcome('claude', sessionId, resolved, failed); } catch {}
      if (!failed && resolved) {
        let syntaxErr = null;
        try { syntaxErr = checkFileSyntax(resolved); } catch {}
        if (syntaxErr) {
          return { stdoutObj: { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: 'Edit saved to ' + path.basename(resolved) + ', BUT fast syntax check failed (fix before running tests):\n' + syntaxErr } }, exitCode: 0, stderr: '' };
        }
      }
    }
    if (toolName === 'Bash') {
      const cmd = toolInput.command ?? '';
      const resp = payload?.tool_response;
      let failed = false;
      if (resp && (resp.is_error === true || resp.interrupted === true)) failed = true;
      if (!failed && resp && (typeof resp.exitCode === 'number' || typeof resp.exit_code === 'number')) {
        const ec = resp.exitCode ?? resp.exit_code;
        if (ec > 0) failed = true;
      }
      try { recordCommandOutcome('claude', sessionId, cmd, failed); } catch {}
      try { recordTier0Usage('claude', sessionId, toolName, toolInput, resp, cwd); } catch {}
    }
    if (String(toolName || '').startsWith('mcp__free-router__') ||
        String(toolName || '').startsWith('mcp__codegraph__') ||
        ['free_analyze_files', 'free_write_draft', 'free_agent_task', 'free_ask', 'codegraph_explore'].includes(toolName)) {
      try { recordTier0Usage('claude', sessionId, toolName, toolInput, payload?.tool_response, cwd); } catch {}
    }
  }

  return { stdoutObj: {}, exitCode: 0, stderr: '' };
}

async function main() {
  let payload = {};
  try {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (raw) payload = JSON.parse(raw);
  } catch {
    process.stdout.write('{}');
    process.exit(0);
    return;
  }
  const eventName = process.argv[2] || payload?.hook_event_name || '';
  let result;
  try {
    result = await handleHook(eventName, payload, {});
  } catch {
    result = { stdoutObj: {}, exitCode: 0, stderr: '' };
  }
  process.stdout.write(JSON.stringify(result.stdoutObj ?? {}));
  process.exit(result.exitCode ?? 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}

