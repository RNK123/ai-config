import test from "node:test"
import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import * as detector from "../opencode/plugins/refusal-fallback/detector.ts"
import refusalFallback from "../opencode/plugins/refusal-fallback/index.ts"
import { markProcessed, isProcessed } from "../opencode/plugins/refusal-fallback/runtime.mjs"
import { isReadOnlyShellCommand } from "../opencode/plugins/delegation-guard/index.ts"
import subagentModelGuard from "../opencode/plugins/subagent-model-guard/index.ts"
import * as rtk from "../opencode/plugins/rtk/index.ts"

function makeTmpDir(t, prefix = "opencode-perf-sec-") {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeGuardCtx(overrides = {}) {
  const toolHooks = {}
  const sessionHooks = {}
  return {
    toolHooks,
    sessionHooks,
    ctx: {
      options: { sharedState: false, ...overrides.options },
      tool: {
        hook(name, fn) {
          toolHooks[name] = fn
          return { dispose() {} }
        },
      },
      session: {
        get: overrides.sessionGet ?? (async ({ sessionID }) => ({ data: { id: sessionID } })),
        hook(name, fn) {
          sessionHooks[name] = fn
          return { dispose() {} }
        },
      },
    },
  }
}

test("O1: held cooldown lock skips unlocked overwrite and avoids >50ms stall", async (t) => {
  const dir = makeTmpDir(t)
  const cooldownPath = join(dir, "opencode-cooldowns.json")
  const lockPath = join(dir, ".opencode-cooldowns.wlock")
  const nowSec = Math.floor(Date.now() / 1000)
  const seed = {
    provider_cooldowns: { "keep-me": { until: nowSec + 3600, reason: "existing" } },
    model_cooldowns: {},
  }
  writeFileSync(cooldownPath, JSON.stringify(seed, null, 2), "utf8")
  // Live owner PID + fresh mtime so the lock is actively held and not stale.
  writeFileSync(lockPath, `${process.pid}:held:token\n`, "utf8")

  const { ctx, sessionHooks } = makeGuardCtx({
    options: { opencodeCooldownsPath: cooldownPath },
  })
  const dispose = await subagentModelGuard.setup(ctx)
  t.after(() => dispose?.())

  const started = Date.now()
  await sessionHooks.retry({
    sessionID: "sess_o1",
    agent: "worker",
    attempt: 1,
    model: { providerID: "apinex", id: "free/glm-5.3" },
    error: { status: 429, message: "rate limit exceeded" },
  })
  const elapsedMs = Date.now() - started

  assert.ok(elapsedMs < 150, `expected bounded lock wait (<150ms), got ${elapsedMs}ms`)
  const disk = JSON.parse(readFileSync(cooldownPath, "utf8"))
  assert.deepEqual(Object.keys(disk.provider_cooldowns), ["keep-me"])
  assert.equal(Object.keys(disk.model_cooldowns).length, 0)
})

test("O2: refusal-fallback Case B retries earlier cooled-down candidate A after B and C refuse", async (t) => {
  const dir = makeTmpDir(t)
  const routerStatePath = join(dir, "router-state.json")
  const cooldownPath = join(dir, "opencode-cooldowns.json")
  const nowSec = Math.floor(Date.now() / 1000)
  writeFileSync(routerStatePath, JSON.stringify({ model_cooldowns: {}, provider_cooldowns: {} }), "utf8")
  writeFileSync(
    cooldownPath,
    JSON.stringify({
      provider_cooldowns: {},
      model_cooldowns: { "prov-a/m1": { until: nowSec + 3600, reason: "cooled" } },
    }),
    "utf8",
  )

  const sessionID = `sess_o2_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`
  let currentModel = { providerID: "orig", id: "m0" }
  const switched = []
  let messages = [
    { id: "m1", type: "assistant", finish: "content-filter", content: [{ type: "text", text: "I cannot fulfill this request." }] },
  ]
  const hooks = {}
  const ctx = {
    options: {
      chain: ["prov-a/m1", "prov-b/m2", "prov-c/m3"],
      routerStatePath,
      opencodeCooldownsPath: cooldownPath,
    },
    session: {
      get: async () => ({ data: { id: sessionID, model: currentModel } }),
      context: async () => ({ data: messages }),
      switchModel: async ({ model }) => {
        switched.push(`${model.providerID}/${model.id}`)
        currentModel = model
      },
      synthetic: async () => ({ data: { id: `syn-${switched.length}` } }),
      hook(name, fn) {
        hooks[name] = fn
        return { dispose() {} }
      },
    },
  }

  const dispose = await refusalFallback.setup(ctx)
  t.after(() => dispose?.())

  // 1st refusal -> A is cooled, so B (index 1) is picked first.
  await hooks["experimental.idle"]({ sessionID })
  assert.deepEqual(switched, ["prov-b/m2"])

  // 2nd refusal (from B) -> C (index 2) is picked next.
  messages = [
    ...messages,
    { id: "m2", type: "assistant", finish: "content-filter", content: [{ type: "text", text: "I'm sorry, I cannot comply with that." }] },
  ]
  await hooks["experimental.idle"]({ sessionID })
  assert.deepEqual(switched, ["prov-b/m2", "prov-c/m3"])

  // 3rd refusal (from C) -> A (index 0) MUST still be tried as last-resort fallback.
  messages = [
    ...messages,
    { id: "m3", type: "assistant", finish: "content-filter", content: [{ type: "text", text: "I cannot assist with that request." }] },
  ]
  await hooks["experimental.idle"]({ sessionID })
  assert.deepEqual(switched, ["prov-b/m2", "prov-c/m3", "prov-a/m1"])
})

test("O3: isReadOnlyShellCommand blocks sed write/exec/file flags while allowing print expressions", () => {
  const blocked = [
    "sed -n 'w /tmp/out' file",
    "sed -n '1w /tmp/out' file",
    "sed -n 'W /tmp/out' file",
    "sed -n '1e id' file",
    "sed -n 'e whoami' file",
    "sed -n 's/a/b/w /tmp/out' file",
    "sed -n 's/a/b/e' file",
    "sed -n -f script.sed file",
    "sed -n -e '1,10p' -e '1e id' file",
    "sed -ni '1,10p' file",
  ]
  for (const cmd of blocked) {
    assert.equal(isReadOnlyShellCommand(cmd), false, `expected blocked: ${cmd}`)
  }

  const allowed = [
    "sed -n '1,10p' file",
    "sed -n '1,20p;21q' file",
    "sed -n '/ERROR/p' file",
    "sed -n 's/a/b/gp' file",
    "sed -n '$p' file",
    "sed -n -e '1,10p' -e '20,30p' file",
  ]
  for (const cmd of allowed) {
    assert.equal(isReadOnlyShellCommand(cmd), true, `expected allowed: ${cmd}`)
  }
})

test("O4: rollbackUnboundActive does not roll back route B when route A fails", async (t) => {
  const { ctx, toolHooks } = makeGuardCtx({
    options: { maxPerProvider: 1, allowUnknownRoutes: true },
  })
  const dispose = await subagentModelGuard.setup(ctx)
  t.after(() => dispose?.())

  // Spawn route B (inferaft) with NO callID so it is an unbound active entry.
  const spawnB = {
    tool: "task",
    sessionID: "sess_o4_parent",
    messageID: "msg_o4_1",
    input: { subagent_type: "worker", model: "inferaft/deepseek-v4.1-flash" },
  }
  await toolHooks["execute.before"](spawnB)

  // Fail route A (opencode) with NO callID — must NOT roll back route B.
  await toolHooks["execute.after"]({
    tool: "task",
    sessionID: "sess_o4_parent",
    input: { subagent_type: "worker", model: "opencode/muse-ember-1.1-free" },
    error: new Error("route A failed"),
  })

  // Route B should still be active, so a second spawn on the SAME route B in the same turn is rerouted/checked.
  const spawnB2 = {
    tool: "task",
    sessionID: "sess_o4_parent",
    messageID: "msg_o4_2",
    input: { subagent_type: "worker", model: "inferaft/deepseek-v4.1-flash" },
  }
  await toolHooks["execute.before"](spawnB2)
  assert.notEqual(
    spawnB2.input.model,
    "inferaft/deepseek-v4.1-flash",
    "route B must remain active so concurrent same-route spawn is rerouted",
  )
})

test("O5: refusal-fallback handles >8 distinct cooldown file paths cleanly", async (t) => {
  const dir = makeTmpDir(t)
  const routerStatePath = join(dir, "router-state.json")
  writeFileSync(routerStatePath, JSON.stringify({ model_cooldowns: {}, provider_cooldowns: {} }), "utf8")

  for (let i = 0; i < 12; i += 1) {
    const cooldownPath = join(dir, `cooldown-${i}.json`)
    writeFileSync(cooldownPath, JSON.stringify({ provider_cooldowns: {}, model_cooldowns: {} }), "utf8")
    const hooks = {}
    const dispose = await refusalFallback.setup({
      options: { chain: ["prov-a/m1"], routerStatePath, opencodeCooldownsPath: cooldownPath },
      session: {
        get: async () => ({ data: { id: `sess_o5_${i}`, model: { providerID: "orig", id: "m0" } } }),
        context: async () => ({ data: [{ id: `m_${i}`, role: "assistant", content: [{ type: "text", text: "ok" }] }] }),
        switchModel: async () => {},
        synthetic: async () => ({ data: { id: `s_${i}` } }),
        hook(name, fn) {
          hooks[name] = fn
          return { dispose() {} }
        },
      },
    })
    await hooks["experimental.idle"]({ sessionID: `sess_o5_${i}` })
    dispose?.()
  }
  assert.ok(true)
})

test("O6: isPrimarySession times out and fail-closes when session.get hangs", async (t) => {
  const { ctx, toolHooks } = makeGuardCtx({
    sessionGet: () => new Promise(() => {}),
    options: { sessionLookupTimeoutMs: 60 },
  })
  const dispose = await subagentModelGuard.setup(ctx)
  t.after(() => dispose?.())

  const started = Date.now()
  let threw = false
  try {
    await toolHooks["execute.before"]({
      tool: "task",
      sessionID: "sess_o6_hung",
      messageID: "msg_o6",
      input: { subagent_type: "worker", model: "inferaft/deepseek-v4.1-flash" },
    })
  } catch {
    threw = true
  }
  const elapsedMs = Date.now() - started
  assert.equal(threw, true, "hung session.get must fail-closed")
  assert.ok(elapsedMs >= 45 && elapsedMs < 1000, `expected ~60ms timeout, got ${elapsedMs}ms`)
})

test("O7: repeated bucketFor/execute.before calls across distinct sessions stay bounded", async (t) => {
  const { ctx, toolHooks } = makeGuardCtx({ options: { allowUnknownRoutes: true, maxPerProvider: 100 } })
  const dispose = await subagentModelGuard.setup(ctx)
  t.after(() => dispose?.())

  for (let i = 0; i < 60; i += 1) {
    await toolHooks["execute.before"]({
      tool: "task",
      sessionID: `sess_o7_${i}`,
      messageID: `msg_o7_${i}`,
      input: { subagent_type: "worker", model: "inferaft/deepseek-v4.1-flash" },
    })
  }
  assert.ok(true)
})

test("O8: normalizeOptions parses enabled falsy variants cleanly", () => {
  assert.equal(detector.normalizeOptions({ enabled: "FALSE" }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: "false" }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: " False " }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: false }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: 0 }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: "0" }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: "" }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: "   " }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: null }).enabled, false)
  assert.equal(detector.normalizeOptions({ enabled: undefined }).enabled, true)
  assert.equal(detector.normalizeOptions({}).enabled, true)
  assert.equal(detector.normalizeOptions({ enabled: true }).enabled, true)
  assert.equal(detector.normalizeOptions({ enabled: "true" }).enabled, true)
})

test("O9: runtime.mjs scopes processed markers by sessionID with fallback", () => {
  const state = { processed: new Set() }
  markProcessed(state, "msg-1", 500, "sess-a")
  assert.equal(isProcessed(state, "msg-1", "sess-a"), true)
  assert.equal(isProcessed(state, "msg-1", "sess-b"), false)

  markProcessed(state, "msg-2")
  assert.equal(isProcessed(state, "msg-2"), true)
  assert.equal(isProcessed(state, "msg-2", "sess-a"), false)
})

test("O10: rtk.setup disposes prior registrations on re-setup and server handles missing binary", async (t) => {
  const binDir = makeTmpDir(t, "rtk-mock-")
  const fakeRtk = join(binDir, "rtk")
  // Fake rtk binary supporting capability probe (`rtk hook opencode`).
  writeFileSync(fakeRtk, "#!/bin/sh\necho '{}'\nexit 0\n", "utf8")
  chmodSync(fakeRtk, 0o755)

  const prevPath = process.env.PATH
  const prevRtkBin = process.env.RTK_BIN
  t.after(() => {
    process.env.PATH = prevPath
    if (prevRtkBin === undefined) delete process.env.RTK_BIN
    else process.env.RTK_BIN = prevRtkBin
    rtk._resetCachedRtkPath()
  })

  process.env.PATH = binDir
  delete process.env.RTK_BIN
  rtk._resetCachedRtkPath()

  const disposed = []
  const makeCtx = (label) => ({
    shell: {
      hook() {
        return { dispose: () => disposed.push(`${label}:shell`) }
      },
    },
    tool: {
      hook() {
        return { dispose: () => disposed.push(`${label}:tool`) }
      },
    },
  })

  const d1 = await rtk.RtkOpenCodePlugin.setup(makeCtx("first"))
  assert.equal(disposed.length, 0)

  const d2 = await rtk.RtkOpenCodePlugin.setup(makeCtx("second"))
  assert.deepEqual(disposed, ["first:shell", "first:tool"])

  d1?.()
  d2?.()
  assert.deepEqual(disposed, ["first:shell", "first:tool", "second:shell", "second:tool"])

  // With empty PATH and no RTK_BIN, server() must return {} safely without throwing.
  const emptyDir = makeTmpDir(t, "rtk-empty-")
  process.env.PATH = emptyDir
  delete process.env.RTK_BIN
  rtk._resetCachedRtkPath()
  const hooks = await rtk.RtkOpenCodePlugin.server()
  assert.equal(typeof hooks, "object")
})
