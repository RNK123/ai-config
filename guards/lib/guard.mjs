// The guard of Claude Code, Cursor and Codex: safety first, then one reminder about free models.

import path from 'node:path';
import * as core from './guard-core.mjs';
import { remind } from './economy.mjs';

// The same tool has a different name in each assistant.
const SAME_TOOL = {
  shell: 'Bash',
  exec_command: 'Bash',
  shell_command: 'Bash',
  read_file: 'Read',
  edit_file: 'Edit',
  strreplace: 'Edit',
  multiedit: 'Edit',
  notebookedit: 'Edit',
  editnotebook: 'Edit',
  write_file: 'Write',
};
const EDITS = new Set(['Edit', 'Write', 'apply_patch']);
const LOOKS = new Set(['Read', 'Grep', 'Glob']);

function filesOf(tool, input, cwd) {
  if (tool === 'apply_patch') return core.extractPatchPaths(input.patch ?? input.input ?? input.raw ?? '', cwd) ?? [];
  return [input.file_path ?? input.notebook_path ?? input.path].filter((file) => typeof file === 'string' && file);
}

function hasFailed(response) {
  if (typeof response === 'string') return /^\s*(?:error|failed|exit code: [1-9])|not found in file/i.test(response);
  if (!response) return false;
  return (
    response.is_error === true ||
    response.interrupted === true ||
    (response.exitCode ?? response.exit_code ?? 0) > 0 ||
    (typeof response.error === 'string' && response.error !== '')
  );
}

export function createGuard(harness) {
  const answer = (fields, stderr = '') => ({
    stdoutObj: fields ? { hookSpecificOutput: fields } : {},
    exitCode: stderr ? 2 : 0,
    stderr,
  });
  const decide = (decision, reason, stderr) =>
    answer({ hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason }, stderr);
  const ask = (reason) => decide('ask', reason);
  const deny = (reason) => decide('deny', reason, harness === 'codex' ? `${reason}\n` : ''); // Codex also wants an exit code

  function checkFiles(tool, files, cwd, session) {
    const secret = files.find((file) => core.isProtectedSecretPath(file, cwd));
    if (secret) return deny(`Protected secret path: ${secret}`);
    if (!EDITS.has(tool)) return null;
    for (const file of files.map((name) => core.resolveTargetPath(name, cwd))) {
      if (core.isCircuitBreakerPath(file, cwd)) {
        return ask(`Circuit breaker path: ${file}. AI settings are changed in the ai-config repository, then installed with: ai-config apply`);
      }
      const loop = core.checkEditLoopGuard(harness, session, file);
      if (loop) return deny(loop);
    }
    return null;
  }

  function checkCommand(command, cwd, session) {
    const refused = core.checkSecretCommand(command, cwd) || core.checkDestructiveCommand(command);
    if (refused) return deny(refused);
    const risky = core.checkForcePushCommand(command) || core.checkCircuitBreakerCommand(command, cwd);
    if (risky) return ask(risky);
    const loop = core.checkCommandLoopGuard(harness, session, command);
    return loop ? deny(loop) : null;
  }

  /** Long builds go through bg-build, and rtk shortens what commands print. */
  function rewrite(input, key, payload, options) {
    const command = input[key];
    const build = core.rewriteBuildOrBenchCommand(command, options) ?? {};
    const shorter = core.applyRtkHook(harness, payload, build.command ?? command, options);
    const final = shorter?.command || build.command || command;
    if (final === command) return answer();
    const decision = shorter?.permissionDecision ?? (harness === 'codex' ? 'allow' : undefined);
    const reason = [build.reason, shorter?.permissionDecisionReason].filter(Boolean).join(' + ');
    return answer({
      hookEventName: 'PreToolUse',
      updatedInput: { ...input, [key]: final },
      ...(decision && { permissionDecision: decision }),
      ...(reason && { permissionDecisionReason: reason }),
    });
  }

  function before(tool, input, cwd, session, payload, options) {
    const key = 'command' in input || !('cmd' in input) ? 'command' : 'cmd';
    const isCommand = tool === 'Bash' && typeof input[key] === 'string';
    const stop =
      (isCommand && checkCommand(input[key], cwd, session)) ||
      ((LOOKS.has(tool) || EDITS.has(tool)) && checkFiles(tool, filesOf(tool, input, cwd), cwd, session));
    if (stop) return stop;
    const reminder = remind(harness, session, tool, input, cwd, options);
    if (reminder) return deny(reminder);
    if (isCommand) return rewrite(input, key, payload, options);
    const nudge = tool === 'Agent' || tool === 'Task' ? core.getSubagentNudge(tool, input) : null;
    return nudge ? answer({ hookEventName: 'PreToolUse', additionalContext: nudge }) : answer();
  }

  function after(tool, input, cwd, session, response) {
    const failed = hasFailed(response);
    if (tool === 'Bash') core.recordCommandOutcome(harness, session, input.command ?? input.cmd ?? '', failed);
    if (tool !== 'Read' && !EDITS.has(tool)) return answer();
    const problems = [];
    for (const file of filesOf(tool, input, cwd).map((name) => core.resolveTargetPath(name, cwd))) {
      if (tool === 'Read') {
        core.resetEditFailures(harness, session, file);
        continue;
      }
      core.recordEditOutcome(harness, session, file, failed);
      const problem = failed ? null : core.checkFileSyntax(file);
      if (problem) problems.push(`${path.basename(file)} was saved, but it no longer parses. Fix it before going on:\n${problem}`);
    }
    return problems.length ? answer({ hookEventName: 'PostToolUse', additionalContext: problems.join('\n') }) : answer();
  }

  return async function handleHook(eventName, payload, options = {}) {
    const name = payload?.tool_name ?? payload?.toolName ?? '';
    const input = payload?.tool_input ?? payload?.toolInput ?? {};
    const call = [SAME_TOOL[name.toLowerCase()] ?? name, input, payload?.cwd ?? process.cwd(), payload?.session_id ?? payload?.sessionId ?? 'default'];
    if (eventName === 'PreToolUse') return before(...call, payload, options);
    if (eventName === 'PostToolUse') return after(...call, payload?.tool_response);
    return answer();
  };
}

/** Read one event, answer it. A guard that breaks must never block the assistant. */
export async function main(handleHook) {
  let result = { stdoutObj: {}, exitCode: 0, stderr: '' };
  try {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    result = await handleHook(process.argv[2] || payload.hook_event_name || payload.hookEventName || '', payload);
  } catch {
    // stay silent
  }
  process.stdout.write(`${JSON.stringify(result.stdoutObj)}\n`);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exitCode = result.exitCode;
}
