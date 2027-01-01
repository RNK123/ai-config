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
} from '../guards/antigravity/rule-guard.mjs';


const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rule-guard-quality-'));
after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

let counter = 0;
function convId() {
  return `qual-${++counter}-${Date.now()}`;
}
function makeLines(n, prefix = 'line') {
  return Array.from({ length: n }, (_, i) => `${prefix} ${i + 1}`).join('\n') + '\n';
}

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

  // 3. A research subagent is left alone: it cannot reach free-router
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
  assert.equal(expRes.decision, 'allow');
  assert.equal(expRes.overwrite, undefined);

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
  assert.match(okBatch.overwrite.Subagents[0].Prompt, /review --diff-range/);
  assert.equal(okBatch.overwrite.Subagents[1].Prompt, 'Open page');

  // 5. The swarm brief also gets the working rules
  const sw = handleSwarmGuard({
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'add', name: 'w1', model: 'Helium (Low)', brief: 'Fix bug' } },
  });
  assert.equal(sw.decision, 'allow');
  assert.match(sw.overwrite?.brief || '', /review --diff-range/);
});
