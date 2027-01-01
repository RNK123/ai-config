import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLAUDE_GUARD = path.join(ROOT, 'guards', 'claude-guard.mjs');
const CODEX_GUARD = path.join(ROOT, 'guards', 'codex-guard.mjs');

const claude = await import(`file://${CLAUDE_GUARD}`);
const codex = await import(`file://${CODEX_GUARD}`);

function tmpDir(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }
function rmDir(d) { try { fs.rmSync(d, { recursive: true, force: true }); } catch {} }

function makeFile(dir, name, lines) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, Array.from({ length: lines }, (_, i) => `line ${i + 1}`).join('\n') + '\n');
  return p;
}

// Claude helpers
async function claudePre(toolName, toolInput, opts = {}) {
  return claude.handleHook('PreToolUse', { tool_name: toolName, tool_input: toolInput, cwd: opts.cwd || process.cwd(), session_id: opts.sessionId || 's1' }, opts);
}
async function claudePost(toolName, toolInput, resp, opts = {}) {
  return claude.handleHook('PostToolUse', { tool_name: toolName, tool_input: toolInput, tool_response: resp, cwd: opts.cwd || process.cwd(), session_id: opts.sessionId || 's1' }, opts);
}

// Codex helpers
async function codexPre(toolName, toolInput, opts = {}) {
  return codex.handleHook('PreToolUse', { tool_name: toolName, tool_input: toolInput, cwd: opts.cwd || process.cwd(), session_id: opts.sessionId || 's1' }, opts);
}
async function codexPost(toolName, toolInput, resp, opts = {}) {
  return codex.handleHook('PostToolUse', { tool_name: toolName, tool_input: toolInput, tool_response: resp, cwd: opts.cwd || process.cwd(), session_id: opts.sessionId || 's1' }, opts);
}

// ---- Claude/Codex delegation tests ----

test('Claude Agent omitted model -> non-blocking with coordinator reminder', async () => {
  const r = await claudePre('Agent', { prompt: 'x' }, {});
  assert.equal(r.exitCode, 0);
  assert.match(r.stdoutObj.hookSpecificOutput.additionalContext, /Coordinator reminder/);
  assert.match(r.stdoutObj.hookSpecificOutput.additionalContext, /small models execute/);
});

test('Claude Agent model opus -> coordinator reminder', async () => {
  const r = await claudePre('Agent', { model: 'opus', prompt: 'x' }, {});
  assert.equal(r.exitCode, 0);
  assert.match(r.stdoutObj.hookSpecificOutput.additionalContext, /Coordinator reminder/);
});

// OpenCode delegation-guard real hook
test('OpenCode delegation-guard real hook invocations', async () => {
  const mod = await import(path.join(ROOT, 'opencode-plugins', 'delegation-guard', 'index.ts'));
  const d = tmpDir('oc-');
  const prevHeadless = process.env.OPENCODE_HEADLESS_WORKER;
  try {
    delete process.env.OPENCODE_HEADLESS_WORKER;
    const big = makeFile(d, 'big.txt', 200);
    const f1 = makeFile(d, 'f1.txt', 50);
    const f2 = makeFile(d, 'f2.txt', 50);
    const f3 = makeFile(d, 'f3.txt', 50);
    fs.mkdirSync(path.join(d, '.codegraph'), { recursive: true });
    let afterTool;
    const ctx = {
      directory: d,
      options: { enabled: true },
      tool: {
        hook: async (name, fn) => {
          if (name === 'execute.after') afterTool = fn;
          return { dispose: () => {} };
        },
      },
      session: { hook: async () => ({ dispose: () => {} }), get: async () => ({ parentID: null }) },
    };
    const dispose = await mod.default.setup(ctx);
    assert.equal(typeof afterTool, 'function');

    const evRead = { tool: 'read', sessionID: 'oc-s1', input: { filePath: big }, output: 'read-ok' };
    await afterTool(evRead);
    assert.match(evRead.output, /free-router analyze/);

    for (const f of [f1, f2]) {
      await afterTool({ tool: 'read', sessionID: 'oc-s2', input: { filePath: f, offset: 1, limit: 40 }, output: 'ok' });
    }
    const ev3 = { tool: 'read', sessionID: 'oc-s2', input: { filePath: f3, offset: 1, limit: 40 }, output: 'ok' };
    await afterTool(ev3);
    assert.match(ev3.output, /free-router analyze/);

    const evGrep = { tool: 'grep', sessionID: 'oc-s3', cwd: d, input: { pattern: 'foo', path: d }, output: 'hit' };
    await afterTool(evGrep);
    assert.match(evGrep.output, /codegraph explore/);

    const bigDiff = Array.from({ length: 170 }, (_, i) => `+line ${i}`).join('\n');
    const evDiff = { tool: 'bash', sessionID: 'oc-s4', input: { command: 'git diff' }, output: bigDiff };
    await afterTool(evDiff);
    assert.match(evDiff.output, /free-router review --diff/);

    process.env.OPENCODE_HEADLESS_WORKER = '1';
    const evWorker = { tool: 'read', sessionID: 'oc-worker', input: { filePath: big }, output: 'worker-ok' };
    await afterTool(evWorker);
    assert.equal(evWorker.output, 'worker-ok');
    if (typeof dispose === 'function') await dispose();
  } finally {
    if (prevHeadless === undefined) delete process.env.OPENCODE_HEADLESS_WORKER;
    else process.env.OPENCODE_HEADLESS_WORKER = prevHeadless;
    rmDir(d);
  }
});

test('subagent-model-guard rejects non-:free infron across spawn, overlay, and adaptive routes', async () => {
  const mod = await import(path.join(ROOT, 'opencode-plugins', 'subagent-model-guard', 'index.ts'));
  const ar = await import(path.join(ROOT, 'opencode-plugins', 'subagent-model-guard', 'adaptive-routes.ts'));
  assert.equal(ar.adaptiveRankScore('infron/foo', {}), 10000);
  assert.equal(ar.adaptiveRankScore('infron/free', {}), 10000);
  assert.notEqual(ar.adaptiveRankScore('infron/m:free', {}), 10000);
  const ranked = ar.rankAdaptiveRoutes(['infron/foo', 'opencode-go/beam-contributor'], {});
  assert.equal(ranked[0], 'opencode-go/beam-contributor');

  const d = tmpDir('smg-');
  try {
    const dynPath = path.join(d, 'dynamic-routes.json');
    fs.writeFileSync(
      dynPath,
      JSON.stringify({
        updatedAt: new Date().toISOString(),
        agentRoutes: { explore: ['infron/paid', 'infron/free', 'opencode-go/beam-contributor'] },
      }),
    );
    let beforeHook;
    const ctx = {
      options: {
        useSharedState: false,
        dynamicRoutes: dynPath,
        routerStatePath: path.join(d, 'rs.json'),
        quotaStatePath: path.join(d, 'qs.json'),
      },
      session: {
        get: async () => ({ parentID: null }),
        hook: async () => ({ dispose: () => {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === 'execute.before') beforeHook = fn;
          return { dispose: () => {} };
        },
      },
      event: { subscribe: async () => ({ dispose: () => {} }) },
    };
    const dispose = await mod.default.setup(ctx);
    assert.equal(typeof beforeHook, 'function');

    for (const badModel of ['infron/paid', 'infron/free']) {
      const ev = { tool: 'subagent', sessionID: 'p-1', input: { agent: 'explore', model: badModel, prompt: 'scan' } };
      let threw = false;
      try {
        await beforeHook(ev);
      } catch {
        threw = true;
      }
      assert.ok(threw || (ev.input.model !== badModel && !String(ev.input.model).startsWith('infron/paid') && ev.input.model !== 'infron/free'));
    }
    if (typeof dispose === 'function') await dispose();
  } finally {
    rmDir(d);
  }
});

test('refusal-fallback sanitize', async () => {
  const mod = await import(path.join(ROOT, 'opencode-plugins', 'refusal-fallback', 'index.ts'));
  assert.equal(typeof mod.isForbiddenInfronRef, 'function');
  assert.equal(mod.isForbiddenInfronRef({ providerID: 'infron', id: 'foo' }), true);
  assert.equal(mod.isForbiddenInfronRef({ providerID: 'infron', id: 'free' }), true);
  const chain = [
    { providerID: 'infron', id: 'foo' },
    { providerID: 'infron', id: 'ok:free' },
    { providerID: 'openrouter', id: 'paid' },
    { providerID: 'openrouter', id: 'free:free' },
  ];
  const out = mod.sanitizeFallbackChain(chain);
  // infron/foo and infron/free stripped; openrouter_paid strictly after openrouter:free
  assert.ok(!out.some(m => m.providerID === 'infron' && m.id === 'foo'));
  const freeIdx = out.findIndex(m => m.providerID === 'openrouter' && m.id === 'free:free');
  const paidIdx = out.findIndex(m => m.providerID === 'openrouter' && m.id === 'paid');
  assert.ok(freeIdx >= 0 && paidIdx > freeIdx);
});

// quota pacing tests
test('opencode_go_pace_status calibrated', async () => {
  const q = await import(path.join(ROOT, 'opencode-plugins', 'subagent-model-guard', 'quota.ts'));
  const go = {
    mode: 'normal',
    monthly: { percent: 30, hours_left: 23.6 * 24 },
    weekly: { percent: 27, hours_left: 100 },
    rolling: { percent: 0, hours_left: 4 },
  };
  const st = q.opencode_go_pace_status(go, Date.now() / 1000);
  assert.equal(st.mode, 'normal');
  assert.equal(st.paceLimited, false);
  const pacing = { mode: st.mode, paceLimited: st.paceLimited, rateLimited: st.rateLimited, reason: st.reason };
  const eco = q.effectiveGoEcoStatus(pacing);
  assert.equal(eco.usable, true);
});

test('opencode_go_pace_status early-cycle spike', async () => {
  const q = await import(path.join(ROOT, 'opencode-plugins', 'subagent-model-guard', 'quota.ts'));
  const go = {
    mode: 'normal',
    monthly: { percent: 25, hours_left: 717.6 },
    weekly: { percent: 5, hours_left: 120 },
    rolling: { percent: 0, hours_left: 4 },
  };
  const st = q.opencode_go_pace_status(go, Date.now() / 1000);
  assert.equal(st.mode, 'conserve');
  assert.equal(st.paceLimited, false);
  const pacing = { mode: st.mode, paceLimited: st.paceLimited, rateLimited: st.rateLimited, reason: st.reason };
  const eco = q.effectiveGoEcoStatus(pacing);
  assert.equal(eco.usable, true);
  assert.equal(eco.softConserve, true);
});

// Antigravity rule-guard
test('Antigravity handleInvokeSubagentGuard Neon/inherit', async () => {
  const d = tmpDir('ag-');
  const prevState = process.env.RULE_GUARD_STATE_DIR;
  try {
    process.env.RULE_GUARD_STATE_DIR = d;
    const rg = await import(path.join(ROOT, 'guards', 'antigravity', 'rule-guard.mjs'));
    const payload = { toolCall: { args: { Subagents: [{ TypeName: 'self', Model: 'Neon', Prompt: 'do stuff' }] } }, conversationId: 'c1' };
    const r = rg.handleInvokeSubagentGuard(payload);
    assert.equal(r.decision, 'allow');
    assert.match(r.additionalContext || '', /flash_lite/);
    assert.match(r.additionalContext || '', /free-router/);
    assert.ok(r.overwrite?.Subagents);
    assert.match(r.overwrite.Subagents[0].Prompt, /Mandatory rules/);
    const payload2 = { toolCall: { args: { Subagents: [{ TypeName: 'r', Model: 'inherit', Prompt: 'a' }, { TypeName: 'r', Model: 'inherit', Prompt: 'b' }] } }, conversationId: 'c2' };
    const r2 = rg.handleInvokeSubagentGuard(payload2);
    assert.equal(r2.decision, 'deny');
  } finally {
    if (prevState === undefined) delete process.env.RULE_GUARD_STATE_DIR;
    else process.env.RULE_GUARD_STATE_DIR = prevState;
    rmDir(d);
  }
});
test('Codex apply_patch Add File ".env" is blocked with exit 2', async () => {
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const patch = '*** Begin Patch\n*** Add File: ".env"\n+API_KEY=secret\n*** End Patch\n';
    const r = await codexPre('apply_patch', { patch }, { cwd: d, sessionId: 'envpatch' });
    assert.equal(r.exitCode, 2);
    assert.match(r.stderr, /secret|protected|\.env/i);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

