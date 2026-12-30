import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GUARD_CORE = path.join(ROOT, 'shared', 'hooks-lib', 'guard-core.mjs');
const CLAUDE_GUARD = path.join(ROOT, 'claude-code', 'hooks', 'claude-guard.mjs');
const CODEX_GUARD = path.join(ROOT, 'codex', 'hooks', 'codex-guard.mjs');

const core = await import(`file://${GUARD_CORE}`);
const claude = await import(`file://${CLAUDE_GUARD}`);
const codex = await import(`file://${CODEX_GUARD}`);

function tmpDir(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }
function rmDir(d) { try { fs.rmSync(d, { recursive: true, force: true }); } catch {} }

function setEnv(k, v) { process.env[k] = v; }
function delEnv(k) { delete process.env[k]; }

function makeFile(dir, name, lines) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, Array.from({ length: lines }, (_, i) => `line ${i + 1}`).join('\n') + '\n');
  return p;
}

function makeTiny(dir, name) {
  return makeFile(dir, name, 10);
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

test('Claude unanalyzed Read >120L slice -> deny', async () => {
  const d = tmpDir('r1-');
  try {
    const f = makeFile(d, 'big.txt', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const r = await claudePre('Read', { file_path: f, limit: 150 }, { cwd: d, sessionId: 'a' });
    assert.equal(r.exitCode, 0);
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(r.stdoutObj.hookSpecificOutput.permissionDecisionReason, /free_analyze_files/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Claude unanalyzed Read whole >180L -> deny', async () => {
  const d = tmpDir('r1-');
  try {
    const f = makeFile(d, 'big.txt', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const r = await claudePre('Read', { file_path: f }, { cwd: d, sessionId: 'b' });
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(r.stdoutObj.hookSpecificOutput.permissionDecisionReason, /free_analyze_files/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Codex unanalyzed read_file >120L slice -> deny exitCode 2', async () => {
  const d = tmpDir('r1-');
  try {
    const f = makeFile(d, 'big.txt', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const r = await codexPre('read_file', { file_path: f, limit: 150 }, { cwd: d, sessionId: 'c' });
    assert.equal(r.exitCode, 2);
    assert.match(r.stderr, /free-router analyze/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('3 consecutive distinct non-tiny reads -> deny', async () => {
  const d = tmpDir('r1-');
  try {
    const f1 = makeFile(d, 'a.txt', 130);
    const f2 = makeFile(d, 'b.txt', 130);
    const f3 = makeFile(d, 'c.txt', 130);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'streak';
    await claudePre('Read', { file_path: f1, limit: 60 }, { cwd: d, sessionId: sid });
    await claudePre('Read', { file_path: f2, limit: 60 }, { cwd: d, sessionId: sid });
    const r3 = await claudePre('Read', { file_path: f3, limit: 60 }, { cwd: d, sessionId: sid });
    assert.equal(r3.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(r3.stdoutObj.hookSpecificOutput.permissionDecisionReason, /Consecutive direct reads/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('tiny manifests exempt across 3+ reads', async () => {
  const d = tmpDir('r1-');
  try {
    const f1 = makeTiny(d, 'a.txt');
    const f2 = makeTiny(d, 'b.txt');
    const f3 = makeTiny(d, 'c.txt');
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'tiny';
    const r1 = await claudePre('Read', { file_path: f1, limit: 5 }, { cwd: d, sessionId: sid });
    const r2 = await claudePre('Read', { file_path: f2, limit: 5 }, { cwd: d, sessionId: sid });
    const r3 = await claudePre('Read', { file_path: f3, limit: 5 }, { cwd: d, sessionId: sid });
    assert.equal(r1.stdoutObj.hookSpecificOutput?.permissionDecision, undefined);
    assert.equal(r2.stdoutObj.hookSpecificOutput?.permissionDecision, undefined);
    assert.equal(r3.stdoutObj.hookSpecificOutput?.permissionDecision, undefined);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('PostToolUse free_analyze_files credits and resets streak', async () => {
  const d = tmpDir('r1-');
  try {
    const f = makeFile(d, 'big.txt', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'cred';
    await claudePre('Read', { file_path: f, limit: 60 }, { cwd: d, sessionId: sid });
    await claudePre('Read', { file_path: f, limit: 60 }, { cwd: d, sessionId: sid });
    // credit via post
    await claudePost('mcp__free-router__free_analyze_files', { paths: [f] }, { is_error: false }, { cwd: d, sessionId: sid });
    const r = await claudePre('Read', { file_path: f, limit: 100 }, { cwd: d, sessionId: sid });
    // analyzed file slice <=160 allowed
    assert.notEqual(r.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('PostToolUse error opens 5 min <=60L fallback hatch', async () => {
  const d = tmpDir('r1-');
  try {
    const f = makeFile(d, 'big.txt', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'fail';
    await claudePost('mcp__free-router__free_analyze_files', { paths: [f] }, { is_error: true }, { cwd: d, sessionId: sid });
    const r = await claudePre('Read', { file_path: f, limit: 50 }, { cwd: d, sessionId: sid });
    assert.notEqual(r.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('New Write >45L test -> deny', async () => {
  const d = tmpDir('r1-');
  try {
    const f = path.join(d, 'tests', 'x.test.js');
    fs.mkdirSync(path.dirname(f), { recursive: true });
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const content = Array.from({ length: 60 }, (_, i) => `l${i}`).join('\n');
    const r = await claudePre('Write', { file_path: f, content }, { cwd: d, sessionId: 'w' });
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(r.stdoutObj.hookSpecificOutput.permissionDecisionReason, /free_write_draft/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Write credited after PostToolUse free_write_draft -> allowed', async () => {
  const d = tmpDir('r1-');
  try {
    const f = path.join(d, 'tests', 'x.test.js');
    fs.mkdirSync(path.dirname(f), { recursive: true });
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'wc';
    await claudePost('mcp__free-router__free_write_draft', { output_path: f }, { is_error: false }, { cwd: d, sessionId: sid });
    const content = Array.from({ length: 60 }, (_, i) => `l${i}`).join('\n');
    const r = await claudePre('Write', { file_path: f, content }, { cwd: d, sessionId: sid });
    assert.notEqual(r.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Codex apply_patch Add File deny', async () => {
  const d = tmpDir('r1-');
  try {
    const f = path.join(d, 'tests', 'x.test.js');
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const patch = `*** Add File: ${f}\n` + Array.from({ length: 60 }, (_, i) => `+l${i}`).join('\n') + '\n*** End Patch\n';
    const r = await codexPre('apply_patch', { patch }, { cwd: d, sessionId: 'ap' });
    assert.equal(r.exitCode, 2);
    assert.match(r.stderr, /free-router draft/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Codex micro apply_patch <=10L per file across 4 files -> allow', async () => {
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    let patch = '';
    for (let i = 0; i < 4; i++) {
      patch += `*** Add File: ${path.join(d, `f${i}.txt`)}\n` + Array.from({ length: 5 }, (_, j) => `+l${j}`).join('\n') + '\n';
    }
    patch += '*** End Patch\n';
    const r = await codexPre('apply_patch', { patch }, { cwd: d, sessionId: 'micro' });
    assert.equal(r.exitCode, 0);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Codex bulk apply_patch >=3 files >=100L -> deny exitCode 2', async () => {
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    let patch = '';
    for (let i = 0; i < 3; i++) {
      patch += `*** Update File: ${path.join(d, `f${i}.txt`)}\n@@\n` + Array.from({ length: 40 }, (_, j) => `+l${j}`).join('\n') + '\n';
    }
    patch += '*** End Patch\n';
    // create files
    for (let i = 0; i < 3; i++) fs.writeFileSync(path.join(d, `f${i}.txt`), 'x\n');
    const r = await codexPre('apply_patch', { patch }, { cwd: d, sessionId: 'bulk' });
    assert.equal(r.exitCode, 2);
    assert.match(r.stderr, /free-router agent/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Shell cat bypass deny', async () => {
  const d = tmpDir('r1-');
  try {
    const f = makeFile(d, 'big.txt', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const r = await claudePre('Bash', { command: `cat ${f}` }, { cwd: d, sessionId: 'cat' });
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('git diff >150L deny', async () => {
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const r = await claudePre('Bash', { command: 'git diff' }, { cwd: d, sessionId: 'diff', diffLineCount: 200 });
    // opts.diffLineCount passed via handleHook opts? claude passes opts to checkDelegationShell? yes opts
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(r.stdoutObj.hookSpecificOutput.permissionDecisionReason, /git diff/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('built-in Grep deny with codegraph', async () => {
  const d = tmpDir('r1-');
  try {
    fs.mkdirSync(path.join(d, '.codegraph'), { recursive: true });
    fs.writeFileSync(path.join(d, '.codegraph', 'codegraph.db'), '');
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const r1 = await claudePre('Grep', { pattern: 'foo', path: d }, { cwd: d, sessionId: 'grep' });
    assert.notEqual(r1.stdoutObj?.hookSpecificOutput?.permissionDecision, 'deny');
    const r2 = await claudePre('Grep', { pattern: 'bar', path: d }, { cwd: d, sessionId: 'grep' });
    assert.equal(r2.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(r2.stdoutObj.hookSpecificOutput.permissionDecisionReason, /codegraph/);
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('Claude Agent omitted model -> non-blocking with additionalContext', async () => {
  const r = await claudePre('Agent', { prompt: 'x' }, {});
  assert.equal(r.exitCode, 0);
  assert.match(r.stdoutObj.hookSpecificOutput.additionalContext, /hierarchy reminder/);
});

test('Claude Agent model opus -> additionalContext', async () => {
  const r = await claudePre('Agent', { model: 'opus', prompt: 'x' }, {});
  assert.equal(r.exitCode, 0);
  assert.match(r.stdoutObj.hookSpecificOutput.additionalContext, /hierarchy reminder/);
});

// OpenCode delegation-guard real hook
test('OpenCode delegation-guard real hook invocations', async () => {
  const mod = await import(path.join(ROOT, 'opencode', 'plugins', 'delegation-guard', 'index.ts'));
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
  const mod = await import(path.join(ROOT, 'opencode', 'plugins', 'subagent-model-guard', 'index.ts'));
  const ar = await import(path.join(ROOT, 'opencode', 'plugins', 'subagent-model-guard', 'adaptive-routes.ts'));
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
  const mod = await import(path.join(ROOT, 'opencode', 'plugins', 'refusal-fallback', 'index.ts'));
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
  const q = await import(path.join(ROOT, 'opencode', 'plugins', 'subagent-model-guard', 'quota.ts'));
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
  const q = await import(path.join(ROOT, 'opencode', 'plugins', 'subagent-model-guard', 'quota.ts'));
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
    const rg = await import(path.join(ROOT, 'antigravity', 'hooks', 'rule-guard.mjs'));
    const payload = { toolCall: { args: { Subagents: [{ TypeName: 'self', Model: 'Neon', Prompt: 'do stuff' }] } }, conversationId: 'c1' };
    const r = rg.handleInvokeSubagentGuard(payload);
    assert.equal(r.decision, 'allow');
    assert.match(r.additionalContext || '', /Helium \(Low\)/);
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
test('CLI free-router draft -o credits output file only, not -c context', async () => {
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'cli-draft';
    await claudePost('Bash', { command: 'free-router draft -o tests/out.mjs -i "spec" -c src/ref.mjs' }, { exit_code: 0 }, { cwd: d, sessionId: sid });
    const out60 = Array.from({ length: 60 }, (_, i) => `l${i}`).join('\n');
    const ref80 = Array.from({ length: 80 }, (_, i) => `l${i}`).join('\n');
    const rOut = await claudePre('Write', { file_path: path.join(d, 'tests', 'out.mjs'), content: out60 }, { cwd: d, sessionId: sid });
    assert.notEqual(rOut.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
    const rRef = await claudePre('Write', { file_path: path.join(d, 'src', 'ref.mjs'), content: ref80 }, { cwd: d, sessionId: sid });
    assert.equal(rRef.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('CLI free-router analyze -p credits every listed path', async () => {
  const d = tmpDir('r1-');
  try {
    const a = makeFile(d, 'a.py', 200);
    const b = makeFile(d, 'b.py', 200);
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'cli-analyze';
    await claudePost('Bash', { command: 'free-router analyze -p "a.py,b.py"' }, { exit_code: 0 }, { cwd: d, sessionId: sid });
    const ra = await claudePre('Read', { file_path: a, limit: 150 }, { cwd: d, sessionId: sid });
    assert.notEqual(ra.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
    const rb = await claudePre('Read', { file_path: b, limit: 150 }, { cwd: d, sessionId: sid });
    assert.notEqual(rb.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('3 drafted test files written after credit are allowed (no false batch block)', async () => {
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'draft-batch';
    const names = ['d1.test.js', 'd2.test.js', 'd3.test.js'];
    const content = Array.from({ length: 50 }, (_, i) => `l${i}`).join('\n');
    for (const n of names) {
      await claudePost('mcp__free-router__free_write_draft', { output_path: path.join(d, n) }, { is_error: false }, { cwd: d, sessionId: sid });
    }
    for (const n of names) {
      const r = await claudePre('Write', { file_path: path.join(d, n), content }, { cwd: d, sessionId: sid });
      assert.notEqual(r.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny', `${n} should be allowed`);
    }
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});

test('isToolResponseError ignores prose containing "error" but flags isError objects', async () => {
  assert.equal(core.isToolResponseError('Summary: no error found in module.'), false);
  assert.equal(core.isToolResponseError({ isError: true }), true);
  const d = tmpDir('r1-');
  try {
    process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(d, 'state');
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const okFile = makeFile(d, 'ok.txt', 200);
    const errFile = makeFile(d, 'err.txt', 200);
    await claudePost('mcp__free-router__free_analyze_files', { paths: [okFile] }, 'no error found', { cwd: d, sessionId: 'ok-cred' });
    const rOk = await claudePre('Read', { file_path: okFile, limit: 150 }, { cwd: d, sessionId: 'ok-cred' });
    assert.notEqual(rOk.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');

    await claudePost('mcp__free-router__free_analyze_files', { paths: [errFile] }, { isError: true }, { cwd: d, sessionId: 'err-cred' });
    const rErr = await claudePre('Read', { file_path: errFile, limit: 130 }, { cwd: d, sessionId: 'err-cred' });
    assert.equal(rErr.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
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

test('8 parallel PostToolUse child processes credit 8 distinct files', async () => {
  const d = tmpDir('r1-');
  try {
    const stateDir = path.join(d, 'state');
    process.env.AI_CONFIG_GUARD_STATE_DIR = stateDir;
    process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
    const sid = 'par';
    const files = Array.from({ length: 8 }, (_, i) => makeFile(d, `par_${i}.py`, 200));
    const env = { ...process.env, AI_CONFIG_GUARD_STATE_DIR: stateDir, AI_CONFIG_FORCE_FREE_ROUTER_OK: '1' };
    const runChild = (f) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLAUDE_GUARD, 'PostToolUse'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
      let stderr = '';
      child.stderr.on('data', (c) => { stderr += c; });
      child.on('error', reject);
      child.on('close', (code) => (code === 0 ? resolve() : reject(new Error(`child exit ${code}: ${stderr}`))));
      child.stdin.end(JSON.stringify({
        tool_name: 'mcp__free-router__free_analyze_files',
        tool_input: { paths: [f] },
        tool_response: { is_error: false },
        cwd: d,
        session_id: sid,
      }));
    });
    await Promise.all(files.map(runChild));
    for (const f of files) {
      // Reset the consecutive-read streak between checks so each one measures only the credit for its own file.
      await claudePost('mcp__free-router__free_ask', {}, { is_error: false }, { cwd: d, sessionId: sid });
      const r = await claudePre('Read', { file_path: f, limit: 150 }, { cwd: d, sessionId: sid });
      assert.notEqual(r.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny', `${path.basename(f)} should be credited`);
    }
  } finally { rmDir(d); delete process.env.AI_CONFIG_GUARD_STATE_DIR; delete process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK; }
});
