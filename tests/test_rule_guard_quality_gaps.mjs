import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  handleWriteGuard,
  handleReadGuard,
  handleMcpToolTracker,
  handlePostToolUse,
  handleSwarmGuard,
  handleInvokeSubagentGuard,
} from '../antigravity/hooks/rule-guard.mjs';
import {
  inspectShellLargeDiffBypass,
} from '../antigravity/hooks/rule-guard-shell.mjs';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rule-guard-quality-'));
after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

let counter = 0;
function convId() {
  return `qual-${++counter}-${Date.now()}`;
}
function makeLines(n, prefix = 'line') {
  return Array.from({ length: n }, (_, i) => `${prefix} ${i + 1}`).join('\n') + '\n';
}

test('write_file full overwrite on existing test/general file nudges free_write_draft with 1-repeat digest override', () => {
  const testFile = path.join(tmpDir, 'existing.test.js');
  const codeFile = path.join(tmpDir, 'existing_mod.js');
  fs.writeFileSync(testFile, makeLines(20), 'utf8');
  fs.writeFileSync(codeFile, makeLines(20), 'utf8');

  const cid = convId();
  const payloadA = { Path: testFile, Content: makeLines(60, 'a'), Overwrite: true };
  const payloadB = { Path: testFile, Content: makeLines(60, 'b'), Overwrite: true };

  // 1st attempt on >45L test overwrite denied with free_write_draft hint
  const r1 = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: payloadA } });
  assert.equal(r1.decision, 'deny');
  assert.match(r1.reason || '', /free_write_draft/);

  // Different content must NOT consume override for payloadA
  const rDiff = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: payloadB } });
  assert.equal(rDiff.decision, 'deny');

  // Exact repeat of payloadA overrides once
  const rRepeat = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: payloadA } });
  assert.equal(rRepeat.decision, 'allow');

  // Small overwrite (<=25L draftable) stays allowed directly
  const rSmall = handleWriteGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'write_file', args: { Path: codeFile, Content: makeLines(20), Overwrite: true } },
  });
  assert.equal(rSmall.decision, 'allow');

  // After free_write_draft runs for this file, overwrite is unlocked immediately
  const cidDraft = convId();
  handleMcpToolTracker({
    conversationId: cidDraft,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_write_draft',
        Arguments: JSON.stringify({ output_path: codeFile, instruction: 'rewrite existing module cleanly' }),
      },
    },
  });
  const rAfterDraft = handleWriteGuard({
    conversationId: cidDraft,
    cwd: tmpDir,
    toolCall: { name: 'write_file', args: { Path: codeFile, Content: makeLines(120), Overwrite: true } },
  });
  assert.equal(rAfterDraft.decision, 'allow');
});

test('PostToolUse unlocks freeRouterFailed fallback on non-zero exitCode even without payload.error', () => {
  const bigFile = path.join(tmpDir, 'exit_code_fallback.txt');
  fs.writeFileSync(bigFile, makeLines(300), 'utf8');
  const cid = convId();

  handlePostToolUse({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'run_command',
      args: { CommandLine: `~/.local/bin/free-router analyze -i "List exported functions with lines" ${bigFile}` },
    },
    toolResponse: { exitCode: 1 },
  });

  // Fallback escape permits 1-repeat override after genuine CLI non-zero exit
  const r1 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: bigFile } } });
  assert.equal(r1.decision, 'deny');
  const r2 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: bigFile } } });
  assert.equal(r2.decision, 'allow');
});

test('handleInvokeSubagentGuard enforces policies and injects MCP footer on Antigravity Subagents array', () => {
  // 1. Forbidden model inside Subagents array is denied
  const badModel = handleInvokeSubagentGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: {
      name: 'invoke_subagent',
      args: { Subagents: [{ TypeName: 'self', Model: 'Opus', Role: 'Coder', Prompt: 'Do work' }] },
    },
  });
  assert.equal(badModel.decision, 'deny');

  // 2. Parallel inherit inside a single Subagents batch is denied
  const parInherit = handleInvokeSubagentGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: {
      name: 'invoke_subagent',
      args: {
        Subagents: [
          { TypeName: 'self', Model: 'inherit', Role: 'A', Prompt: 'Task A' },
          { TypeName: 'self', Model: 'inherit', Role: 'B', Prompt: 'Task B' },
        ],
      },
    },
  });
  assert.equal(parInherit.decision, 'deny');
  assert.match(parInherit.reason || '', /parallel/i);

  // 3. Expensive research inside Subagents array is steered to free_analyze_files
  const expRes = handleInvokeSubagentGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: {
      name: 'invoke_subagent',
      args: {
        Subagents: [{ TypeName: 'research', Model: 'pro', Role: 'Explorer', Prompt: 'Explore the local codebase' }],
      },
    },
  });
  assert.equal(expRes.decision, 'deny');
  assert.match(expRes.reason || '', /free_analyze_files/);

  // 4. Allowed batch injects SUBAGENT_MCP_FOOTER on self entry and leaves browser untouched
  const okBatch = handleInvokeSubagentGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: {
      name: 'invoke_subagent',
      args: {
        Subagents: [
          { TypeName: 'self', Model: 'flash', Role: 'Helper', Prompt: 'Implement helper' },
          { TypeName: 'browser', Model: 'flash', Role: 'Preview', Prompt: 'Open page' },
        ],
      },
    },
  });
  assert.equal(okBatch.decision, 'allow');
  assert.ok(Array.isArray(okBatch.overwrite?.Subagents));
  assert.match(okBatch.overwrite.Subagents[0].Prompt, /free_analyze_files/);
  assert.match(okBatch.overwrite.Subagents[0].Prompt, /free-router review --diff/);
  assert.match(okBatch.overwrite.Subagents[0].Prompt, /free_ask\(mode="critic"\)/);
  assert.equal(okBatch.overwrite.Subagents[1].Prompt, 'Open page');

  // 5. Swarm brief footer includes both review and ask --diff-range
  const sw = handleSwarmGuard({
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'add', name: 'w1', model: 'Helium (Low)', brief: 'Fix bug' } },
  });
  assert.equal(sw.decision, 'allow');
  assert.match(sw.overwrite?.brief || '', /free-router review --diff-range/);
  assert.match(sw.overwrite?.brief || '', /free-router ask --diff-range/);
});

test('inspectShellLargeDiffBypass catches large git log -p while allowing compact git log', () => {
  const repoDir = path.join(tmpDir, 'git-log-repo');
  fs.mkdirSync(repoDir, { recursive: true });
  const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
  const git = (...args) => execFileSync('git', args, { cwd: repoDir, env: cleanEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  git('init');
  git('config', 'user.name', 'Test User');
  git('config', 'user.email', 'test@example.com');
  git('config', 'core.hooksPath', '/dev/null');
  fs.writeFileSync(path.join(repoDir, 'big.txt'), makeLines(220, 'v1'), 'utf8');
  git('add', '.');
  git('commit', '-m', 'init');
  fs.writeFileSync(path.join(repoDir, 'big.txt'), makeLines(220, 'v2'), 'utf8');
  git('add', '.');
  git('commit', '-m', 'big change');

  // Plain git log, --stat, and --no-patch must stay allowed
  assert.equal(inspectShellLargeDiffBypass('git log -n 5', repoDir).length, 0);
  assert.equal(inspectShellLargeDiffBypass('git log --stat -n 5', repoDir).length, 0);
  assert.equal(inspectShellLargeDiffBypass('git log -p --no-patch -n 2', repoDir).length, 0);

  // Large git log -p and git log -p --stat must be caught
  const pRes = inspectShellLargeDiffBypass('git log -p -n 1', repoDir);
  assert.equal(pRes.length, 1);
  assert.equal(pRes[0].subcmd, 'log');
  assert.ok(pRes[0].diffLines > 150);

  const pStatRes = inspectShellLargeDiffBypass('git log -p --stat -n 1', repoDir);
  assert.equal(pStatRes.length, 1);
});
