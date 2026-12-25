import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { capParallelismFlags, inspectShellReadBypass } from '../antigravity/hooks/rule-guard-shell.mjs';
import refusalFallback from '../opencode/plugins/refusal-fallback/index.ts';
import subagentModelGuard from '../opencode/plugins/subagent-model-guard/index.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEMPLATE_PATH = path.join(REPO_ROOT, 'opencode', 'opencode.json.template');

function makeTmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-cfg-af-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('P1-13: rtk cat/head/sed/awk/read unwrap catches shell read bypasses', (t) => {
  const dir = makeTmpDir(t);
  const big = path.join(dir, 'big.py');
  fs.writeFileSync(big, Array.from({ length: 220 }, (_, i) => `x_${i} = ${i}`).join('\n') + '\n');

  for (const cmd of [
    'rtk cat big.py',
    'rtk head -n 50 big.py',
    'rtk sed -n 1,20p big.py',
    "rtk awk '{print}' big.py",
    'rtk read big.py',
  ]) {
    const hits = inspectShellReadBypass(cmd, dir);
    assert.ok(
      hits.some((h) => h.resolved === fs.realpathSync(big)),
      `expected read bypass hit for: ${cmd}`,
    );
  }
});

test('P1-13: capParallelismFlags caps pytest -n/--numprocesses without touching head -n or git log -n', () => {
  assert.equal(capParallelismFlags('pytest -n 8 tests/'), 'pytest -n 4 tests/');
  assert.equal(capParallelismFlags('pytest -n auto tests/'), 'pytest -n 4 tests/');
  assert.equal(capParallelismFlags('pytest --numprocesses=12 tests/'), 'pytest --numprocesses=4 tests/');
  assert.equal(capParallelismFlags('pytest -n8 tests/'), 'pytest -n4 tests/');
  assert.equal(
    capParallelismFlags('pytest -n 8 tests/ && head -n 50 foo.py && git log -n 20'),
    'pytest -n 4 tests/ && head -n 50 foo.py && git log -n 20',
  );
  assert.equal(capParallelismFlags('pytest -n 2 tests/'), 'pytest -n 2 tests/');
});

test('P1-12: refusal-fallback disables cleanly when OPENCODE_HEADLESS_WORKER=1', async (t) => {
  const prev = process.env.OPENCODE_HEADLESS_WORKER;
  process.env.OPENCODE_HEADLESS_WORKER = '1';
  t.after(() => {
    if (prev === undefined) delete process.env.OPENCODE_HEADLESS_WORKER;
    else process.env.OPENCODE_HEADLESS_WORKER = prev;
  });

  let hookCalls = 0;
  const dispose = await refusalFallback.setup({
    options: { enabled: true, chain: [{ providerID: 'prov-a', id: 'm1' }] },
    session: {
      async hook() {
        hookCalls += 1;
        return { dispose() {} };
      },
    },
  });
  if (typeof dispose === 'function') dispose();
  assert.equal(hookCalls, 0);
});

test('P1-12: refusal-fallback respects opencode-cooldowns.json when ordering fallback candidates', async (t) => {
  const dir = makeTmpDir(t);
  const routerStatePath = path.join(dir, 'router-state.json');
  const opencodeCooldownsPath = path.join(dir, 'opencode-cooldowns.json');
  fs.writeFileSync(routerStatePath, '{}\n');
  fs.writeFileSync(
    opencodeCooldownsPath,
    JSON.stringify({
      model_cooldowns: { 'prov-a/m1': { until: Math.floor(Date.now() / 1000) + 3600, reason: 'cooling' } },
      provider_cooldowns: {},
    }),
  );

  let idleHook = null;
  const switched = [];
  const dispose = await refusalFallback.setup({
    options: {
      enabled: true,
      routerStatePath,
      opencodeCooldownsPath,
      chain: ['prov-a/m1', 'prov-b/m2'],
    },
    session: {
      async hook(name, fn) {
        if (name === 'experimental.idle') idleHook = fn;
        return { dispose() {} };
      },
      async get() {
        return { data: { id: 'sess_rf_cd', model: { providerID: 'orig', id: 'm0' } } };
      },
      async context() {
        return {
          data: [
            {
              id: 'msg_refusal_cd',
              type: 'assistant',
              finish: 'content-filter',
              content: [{ type: 'text', text: '' }],
            },
          ],
        };
      },
      async switchModel({ model }) {
        switched.push(`${model.providerID}/${model.id}`);
      },
      async synthetic() {
        return { data: { id: 'syn_1' } };
      },
    },
  });
  t.after(() => typeof dispose === 'function' && dispose());

  assert.ok(idleHook, 'experimental.idle hook should be registered');
  await idleHook({ sessionID: 'sess_rf_cd' });
  assert.deepEqual(switched, ['prov-b/m2']);
});

async function setupGuardHelper(t, options = {}) {
  let beforeHook = null;
  let retryHook = null;
  const switches = [];
  const queue = [];
  let waiter = null;
  let closed = false;
  const pushEvent = async (ev) => {
    queue.push(ev);
    if (waiter) {
      const resolve = waiter;
      waiter = null;
      resolve();
    }
    // Give the plugin's async for-await event loop a tick to process the event.
    await new Promise((r) => setTimeout(r, 10));
  };
  const dispose = await subagentModelGuard.setup({
    options: {
      enabled: true,
      configPath: TEMPLATE_PATH,
      dynamicRoutes: false,
      dynamicQuota: false,
      useSharedState: false,
      latencyStatsPath: '',
      opencodeDbPath: '',
      ...options,
    },
    session: {
      get: async () => ({ parentID: null }),
      switchModel: async ({ model }) => {
        switches.push(`${model.providerID}/${model.id}`);
      },
      hook: async (name, fn) => {
        if (name === 'retry') retryHook = fn;
        return { dispose() {} };
      },
    },
    tool: {
      hook: async (name, fn) => {
        if (name === 'execute.before') beforeHook = fn;
        return { dispose() {} };
      },
    },
    event: {
      subscribe: () => ({
        [Symbol.asyncIterator]() {
          return {
            async next() {
              while (queue.length === 0 && !closed) {
                await new Promise((r) => {
                  waiter = r;
                });
              }
              if (queue.length > 0) return { value: queue.shift(), done: false };
              return { value: undefined, done: true };
            },
          };
        },
      }),
    },
  });
  t.after(() => {
    closed = true;
    if (waiter) {
      const resolve = waiter;
      waiter = null;
      resolve();
    }
    if (typeof dispose === 'function') dispose();
  });
  return { beforeHook, retryHook, pushEvent, switches };
}

test('P0-6/P1-12/P2-8: subagent-model-guard persists 0600, merges disk entries, preserves cache on corrupt read, clears on idle success', async (t) => {
  const dir = makeTmpDir(t);
  const routerStatePath = path.join(dir, 'router-state.json');
  const opencodeCooldownsPath = path.join(dir, 'opencode-cooldowns.json');
  const nowSec = Math.floor(Date.now() / 1000);
  fs.writeFileSync(routerStatePath, '{}\n');
  fs.writeFileSync(
    opencodeCooldownsPath,
    JSON.stringify({
      provider_cooldowns: {},
      model_cooldowns: {
        'groq/other-model': { until: nowSec + 3600, reason: 'external-writer', streak: 1 },
      },
    }),
  );

  const { beforeHook, pushEvent } = await setupGuardHelper(t, {
    routerStatePath,
    opencodeCooldownsPath,
  });

  // Trigger apinex 402 failure -> persists 0600 and merges with external groq entry
  await pushEvent({
    type: 'session.execution.failed',
    data: {
      sessionID: 'sess_fail_402',
      model: { providerID: 'apinex', modelID: 'free/glm-5.3' },
      error: { status: 402, message: 'HTTP 402 payment required' },
    },
  });

  assert.equal(fs.statSync(opencodeCooldownsPath).mode & 0o777, 0o600);
  const afterFail = JSON.parse(fs.readFileSync(opencodeCooldownsPath, 'utf8'));
  assert.ok(afterFail.model_cooldowns['groq/other-model'], 'external disk entry must be merged, not clobbered');
  assert.ok(afterFail.provider_cooldowns.apinex, 'apinex provider cooldown should be persisted');

  // Corrupt opencode-cooldowns.json temporarily -> plugin must not crash or poison cache
  fs.writeFileSync(opencodeCooldownsPath, '{corrupt json');
  const spawnEv = {
    sessionID: 'sess_spawn_corrupt',
    messageID: 'm_corrupt',
    tool: 'task',
    input: { agent: 'worker', subagent_type: 'worker', model: 'apinex/free/glm-5.3' },
  };
  await beforeHook(spawnEv);
  assert.notEqual(spawnEv.input.model, 'apinex/free/glm-5.3', 'cooling apinex route must still be rerouted during transient corrupt read');

  // Restore valid file and fire session.idle success on a fresh session -> clears apinex while keeping groq/other-model
  fs.writeFileSync(opencodeCooldownsPath, JSON.stringify(afterFail, null, 2) + '\n', { mode: 0o600 });
  await pushEvent({
    type: 'session.idle',
    data: {
      sessionID: 'sess_recovered_ok',
      background: [],
      model: { providerID: 'apinex', modelID: 'free/glm-5.3' },
    },
  });
  const afterClear = JSON.parse(fs.readFileSync(opencodeCooldownsPath, 'utf8'));
  assert.equal(afterClear.provider_cooldowns.apinex, undefined, 'recovered provider cooldown should be cleared on success');
  assert.ok(afterClear.model_cooldowns['groq/other-model'], 'unrelated model cooldown must remain');
});

test('P1-12: subagent-model-guard onRetry sets retry:false on attempt 1 when already cooling and no healthy alternative exists', async (t) => {
  const dir = makeTmpDir(t);
  const routerStatePath = path.join(dir, 'router-state.json');
  const opencodeCooldownsPath = path.join(dir, 'opencode-cooldowns.json');
  const until = Math.floor(Date.now() / 1000) + 3600;
  const allProvs = ['apinex', 'opencode', 'opencode-go', 'inferaft', 'infron', 'openrouter', 'tokenlab', 'groq', 'routeway', 'cheapllm'];
  const provider_cooldowns = Object.fromEntries(allProvs.map((p) => [p, { until, reason: 'all-cooling' }]));
  fs.writeFileSync(routerStatePath, JSON.stringify({ provider_cooldowns, model_cooldowns: {} }));
  fs.writeFileSync(opencodeCooldownsPath, JSON.stringify({ provider_cooldowns, model_cooldowns: {} }));

  const { retryHook } = await setupGuardHelper(t, { routerStatePath, opencodeCooldownsPath });
  const ev = {
    sessionID: 'sess_exhausted',
    agent: 'worker',
    attempt: 1,
    model: { providerID: 'apinex', modelID: 'free/glm-5.3' },
    error: { message: 'transient 503 overloaded' },
  };
  await retryHook(ev);
  assert.deepEqual(ev.decision, { retry: false });
});
