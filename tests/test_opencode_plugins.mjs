import { test, describe } from "node:test"
import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import * as detector from "../opencode-plugins/refusal-fallback/detector.ts"
import refusalFallback from "../opencode-plugins/refusal-fallback/index.ts"
import delegationGuard from "../opencode-plugins/delegation-guard/index.ts"
import * as routes from "../opencode-plugins/subagent-model-guard/routes.ts"
import { readQuotaPacing, knownResetMsForProvider, NORMAL_PACING } from "../opencode-plugins/subagent-model-guard/quota.ts"
import {
  LatencyTracker,
  PRIMARY_MODEL_DIVERSITY_PENALTY,
  adaptiveRankScore,
  rankAdaptiveRoutes,
} from "../opencode-plugins/subagent-model-guard/adaptive-routes.ts"
import subagentModelGuard from "../opencode-plugins/subagent-model-guard/index.ts"
import * as rtk from "../opencode-plugins/rtk/index.ts"
import desktopNotify from "../opencode-plugins/desktop-notify/index.ts"
import { readDynamicRoutes } from "../opencode-plugins/subagent-model-guard/dynamic-routes.ts"

const __dirname = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = join(__dirname, "..")
const TEMPLATE_PATH = join(REPO_ROOT, "settings", "opencode.json")

async function waitUntil(cond, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (cond()) return true
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  return Boolean(cond())
}

// ---------------------------------------------------------------------------
// refusal-fallback/detector.ts
// ---------------------------------------------------------------------------

describe("refusal-fallback/detector.ts", () => {
  const assistantMsg = (extra) => ({
    type: "assistant",
    content: [{ type: "text", text: "ok" }],
    ...extra,
  })

  test("finish=error with policy keyword in object response.body -> policy-error", () => {
    const res = detector.detectRefusal(
      assistantMsg({
        finish: "error",
        content: [],
        error: {
          response: {
            body: {
              error: {
                code: "content_policy_violation",
                message: "blocked by safety filter",
              },
            },
          },
        },
      }),
    )
    assert.deepEqual(res, { refused: true, reason: "policy-error", matched: "policy-error" })
  })

  test("finish=error with non-policy object body -> not refused", () => {
    const res = detector.detectRefusal(
      assistantMsg({
        finish: "error",
        content: [],
        error: {
          response: {
            body: { error: { code: "rate_limit", message: "try again later" } },
          },
        },
      }),
    )
    assert.deepEqual(res, { refused: false })
  })

  test("finish=error with circular object body does not throw", () => {
    const body = { error: "timeout" }
    body.self = body
    const res = detector.detectRefusal(
      assistantMsg({
        finish: "error",
        content: [],
        error: { response: { body } },
      }),
    )
    assert.deepEqual(res, { refused: false })
  })

  test("precedence: content-filter without tool calls -> refused; with tool part -> not refused", () => {
    assert.deepEqual(
      detector.detectRefusal(assistantMsg({ finish: "content-filter", content: [{ type: "text", text: "" }] })),
      { refused: true, reason: "content-filter" },
    )
    assert.deepEqual(
      detector.detectRefusal(
        assistantMsg({
          finish: "content-filter",
          content: [
            { type: "text", text: "Running tool" },
            { type: "tool", name: "shell", input: { command: "ls" } },
          ],
        }),
      ),
      { refused: false },
    )
    assert.deepEqual(
      detector.detectRefusal(assistantMsg({ finish: "tool-calls", content: [] })),
      { refused: false },
    )
  })

  test("English/French refusal text detected; substantial fenced code block ignored", () => {
    const en = detector.detectRefusal(
      assistantMsg({
        finish: "stop",
        content: [{ type: "text", text: "I cannot assist with that request because it violates policy." }],
      }),
    )
    assert.equal(en.refused, true)
    assert.equal(en.reason, "text")

    const fr = detector.detectRefusal(
      assistantMsg({
        finish: "stop",
        content: [{ type: "text", text: "Je ne peux pas répondre à cette demande." }],
      }),
    )
    assert.equal(fr.refused, true)
    assert.equal(fr.reason, "text")

    const code = detector.detectRefusal(
      assistantMsg({
        finish: "stop",
        content: [
          {
            type: "text",
            text: "I cannot run this directly, here is code:\n```js\nfunction runCheck(input) { return input.trim().toLowerCase().length > 0 }\n```",
          },
        ],
      }),
    )
    assert.deepEqual(code, { refused: false })
  })

  test("collectCompactionBindings ignores all-undefined object state", () => {
    const bindings = detector.collectCompactionBindings([
      {
        id: "m1",
        type: "compaction",
        status: "completed",
        native: { foo: undefined, bar: undefined },
      },
      {
        id: "m2",
        type: "compaction",
        status: "completed",
        native: { providerID: "opencode-go", summary: undefined },
      },
      {
        id: "m3",
        type: "compaction",
        status: "completed",
        native: "   ",
      },
      {
        id: "m4",
        type: "compaction",
        status: "completed",
        native: "opaque-native-token",
        model: { providerID: "tokenlab" },
      },
      {
        id: "m5",
        type: "compaction",
        status: "completed",
        native: [],
      },
      {
        id: "m6",
        type: "compaction",
        status: "completed",
        native: [{ data: "x" }],
        metadata: { provider: "infron" },
      },
    ])
    assert.deepEqual(bindings, [
      { id: "m2", provider: "opencode-go" },
      { id: "m4", provider: "tokenlab" },
      { id: "m6", provider: "infron" },
    ])
  })
})

// ---------------------------------------------------------------------------
// subagent-model-guard/routes.ts vs opencode.json.template
// ---------------------------------------------------------------------------

describe("subagent-model-guard/routes.ts invariants", () => {
  const template = JSON.parse(readFileSync(TEMPLATE_PATH, "utf8"))
  const templateAgents = template.agents ?? template.agent ?? {}
  const configuredModels = new Set()
  for (const [provider, cfg] of Object.entries(template.provider ?? {})) {
    for (const modelId of Object.keys(cfg?.models ?? {})) {
      configuredModels.add(`${provider}/${modelId}`.toLowerCase())
    }
  }

  test("every SUGGESTION_POOLS[agent] route is allowed by AGENT_FREE_ROUTES[agent]", () => {
    for (const [agent, suggestions] of Object.entries(routes.SUGGESTION_POOLS)) {
      const allowed = new Set((routes.AGENT_FREE_ROUTES[agent] ?? []).map((r) => r.toLowerCase()))
      assert.ok(allowed.size > 0, `missing AGENT_FREE_ROUTES entry for ${agent}`)
      for (const route of suggestions) {
        assert.ok(
          allowed.has(route.toLowerCase()),
          `SUGGESTION_POOLS.${agent} contains disallowed route "${route}"`,
        )
      }
    }
  })

  test("SUGGESTION_POOLS.reviewer includes every PAID_P1_ROUTES entry", () => {
    const rev = new Set(routes.SUGGESTION_POOLS.reviewer.map((r) => r.toLowerCase()))
    for (const route of routes.PAID_P1_ROUTES) {
      assert.ok(rev.has(route.toLowerCase()), `missing PAID_P1 route in SUGGESTION_POOLS.reviewer: ${route}`)
    }
  })

  test("Go eco and vision routes keep Savant 1.5 without superseded 1.4", () => {
    assert.ok(routes.GO_ECO_ROUTES.includes("opencode-go/subq-savant-1.5"))
    assert.equal(routes.GO_ECO_ROUTES.includes("opencode-go/subq-savant-1.4"), false)
    assert.ok(routes.VISION_ROUTES.includes("opencode-go/subq-savant-1.5"))
    assert.equal(routes.VISION_ROUTES.includes("opencode-go/subq-savant-1.4"), false)
    assert.ok(
      !routes.ZEN_FREE_ROUTES.includes(routes.BUILTIN_AGENT_DEFAULTS.vision) &&
        routes.VISION_ROUTES.includes(routes.BUILTIN_AGENT_DEFAULTS.vision),
      `BUILTIN_AGENT_DEFAULTS.vision must stay on a non-Zen vision route (got ${routes.BUILTIN_AGENT_DEFAULTS.vision})`,
    )
    const agentsMd = readFileSync(join(REPO_ROOT, "instructions", "opencode.md"), "utf8")
    assert.ok(agentsMd.includes("opencode-go/subq-savant-1.5") || agentsMd.includes("subq-savant-1.5"))
    assert.equal(agentsMd.includes("opencode-go/subq-savant-1.4"), false)
    assert.equal(agentsMd.includes("`subq-savant-1.4`"), false)
  })

  test("GO_ECO_ROUTES and GO_OFF_QUOTA_ROUTES are cleanly separated", () => {
    const eco = new Set(routes.GO_ECO_ROUTES.map((r) => r.toLowerCase()))
    for (const route of routes.GO_OFF_QUOTA_ROUTES) {
      assert.ok(!eco.has(route.toLowerCase()), `GO_ECO_ROUTES should not include off-quota route ${route}`)
    }
    assert.deepEqual(routes.PAID_P1_ROUTES, [...routes.GO_REVIEWER_ONLY_ROUTES, ...routes.OPENROUTER_P1_ROUTES])
  })

  test("zero references to retired Infron models in routes.ts or AGENTS.md", () => {
    const retired = [
      "infron/deepseek/deepseek-v4.1-flash-1017:free",
      "infron/qwen/qwen3.8-27b:free",
    ]
    for (const [name, value] of Object.entries(routes)) {
      const items = Array.isArray(value)
        ? value
        : value && typeof value === "object" && !(value instanceof Set)
          ? Object.values(value).flat()
          : []
      for (const entry of items) {
        if (typeof entry !== "string") continue
        for (const bad of retired) {
          assert.notEqual(entry.toLowerCase(), bad, `retired model "${bad}" found in routes.${name}`)
        }
      }
    }
    const agentsMd = readFileSync(join(REPO_ROOT, "instructions", "opencode.md"), "utf8")
    for (const bad of retired) {
      assert.ok(!agentsMd.includes(bad), `retired model "${bad}" found in opencode/AGENTS.md`)
    }
  })

  test("every non-builtin route exists in opencode.json.template", () => {
    const seen = new Set()
    for (const [name, value] of Object.entries(routes)) {
      if (!Array.isArray(value)) continue
      for (const route of value) {
        seen.add(`${name}:${route}`)
        const slash = route.indexOf("/")
        const provider = slash >= 0 ? route.slice(0, slash) : route
        if (provider === "opencode" || provider === "opencode-go") continue
        assert.ok(
          configuredModels.has(route.toLowerCase()),
          `route "${route}" (in ${name}) is missing from opencode.json.template provider.*.models`,
        )
      }
    }
    for (const [agent, route] of Object.entries(routes.BUILTIN_AGENT_DEFAULTS)) {
      const provider = route.slice(0, route.indexOf("/"))
      if (provider === "opencode" || provider === "opencode-go") continue
      assert.ok(
        configuredModels.has(route.toLowerCase()),
        `BUILTIN_AGENT_DEFAULTS.${agent} route "${route}" is missing from opencode.json.template`,
      )
    }
    assert.ok(seen.size > 0)
  })

  test("BUILTIN_AGENT_DEFAULTS matches opencode.json.template (including boss and mega)", () => {
    assert.equal(routes.BUILTIN_AGENT_DEFAULTS.boss, templateAgents.boss?.model)
    assert.equal(routes.BUILTIN_AGENT_DEFAULTS.mega, templateAgents.mega?.model)
    for (const [agent, model] of Object.entries(routes.BUILTIN_AGENT_DEFAULTS)) {
      if (templateAgents[agent]?.model) {
        assert.equal(
          model,
          templateAgents[agent].model,
          `BUILTIN_AGENT_DEFAULTS.${agent} drifted from opencode.json.template`,
        )
      }
      const allowed = routes.AGENT_FREE_ROUTES[agent]
      if (Array.isArray(allowed)) {
        assert.ok(
          allowed.map((r) => r.toLowerCase()).includes(model.toLowerCase()),
          `BUILTIN_AGENT_DEFAULTS.${agent} route "${model}" is missing from AGENT_FREE_ROUTES.${agent}`,
        )
      }
    }
  })

  test("rare high-stakes agents use Go Eco/Pro defaults while high-volume roles stay off-quota", () => {
    assert.equal(template.model, "opencode-go/beam-contributor")
    assert.equal(templateAgents.reviewer?.model, "opencode-go/deepseek-v4.1-flash")
    assert.ok(routes.GO_PRO_ROUTES.includes(templateAgents.architect?.model), `architect must stay on Go Pro, got ${templateAgents.architect?.model}`)
    assert.ok(routes.GO_PRO_ROUTES.includes(templateAgents.boss?.model), `boss must stay on Go Pro, got ${templateAgents.boss?.model}`)
    assert.ok(
      routes.GO_ECO_ROUTES.includes(templateAgents.mega?.model) && routes.MEGA_ROUTES.includes(templateAgents.mega?.model),
      `mega must stay on a 1M Go Eco route, got ${templateAgents.mega?.model}`,
    )
    for (const role of ["worker", "general", "summarizer", "compaction"]) {
      assert.equal(templateAgents[role]?.model, "opencode-go/beam-contributor", `${role} must stay off-quota`)
    }
    const offQuotaGo = new Set(["opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"])
    for (const role of ["fast", "explore"]) {
      assert.ok(offQuotaGo.has(templateAgents[role]?.model), `${role} must stay off-quota (got ${templateAgents[role]?.model})`)
      assert.equal(templateAgents[role]?.model, routes.BUILTIN_AGENT_DEFAULTS[role])
    }
    assert.ok(
      !routes.ZEN_FREE_ROUTES.includes(templateAgents.vision?.model) &&
        routes.VISION_ROUTES.includes(templateAgents.vision?.model),
      `vision must stay on a non-Zen vision route (got ${templateAgents.vision?.model})`,
    )
    assert.ok(
      routes.UNCENSORED_ROUTES.includes(templateAgents.uncensored?.model) &&
        !routes.GO_ECO_ROUTES.includes(templateAgents.uncensored?.model) &&
        !routes.GO_PRO_ROUTES.includes(templateAgents.uncensored?.model),
      `uncensored must stay on an off-quota uncensored route (got ${templateAgents.uncensored?.model})`,
    )
    assert.equal(templateAgents.uncensored?.model, routes.BUILTIN_AGENT_DEFAULTS.uncensored)
    assert.ok(routes.GO_ECO_ROUTES.includes("opencode-go/deepseek-v4.1-flash"))
    assert.ok(routes.GO_PRO_ROUTES.includes("opencode-go/kimi-k3.2-flash"))
    assert.ok(routes.GO_PRO_ROUTES.includes("opencode-go/kimi-k3.1-pro"))
    assert.ok(routes.BOSS_ROUTES.includes("opencode-go/kimi-k3.1-pro"))
    assert.equal(routes.PRIMARY_ROUTES.includes("opencode-go/kimi-k3.1-pro"), false)
    assert.equal(routes.AGENT_FREE_ROUTES.build.includes("opencode-go/kimi-k3.1-pro"), false)
  })
})

// ---------------------------------------------------------------------------
// subagent-model-guard/quota.ts
// ---------------------------------------------------------------------------

describe("subagent-model-guard/quota.ts", () => {
  function makeTempDir(t) {
    const dir = mkdtempSync(join(tmpdir(), "opencode-quota-test-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  test("missing and corrupt files fail open to NORMAL_PACING", (t) => {
    const dir = makeTempDir(t)
    assert.deepEqual(readQuotaPacing(join(dir, "missing.json")), NORMAL_PACING)

    const corrupt = join(dir, "corrupt.json")
    writeFileSync(corrupt, "{not json", "utf8")
    assert.deepEqual(readQuotaPacing(corrupt), NORMAL_PACING)
  })

  test("fresh burn_heavy, burn, conserve, and stale modes", (t) => {
    const dir = makeTempDir(t)
    const nowMs = 1_800_000_000_000
    const nowSec = nowMs / 1000

    const pHeavy = join(dir, "heavy.json")
    writeFileSync(
      pHeavy,
      JSON.stringify({ opencode_go: { mode: "burn_heavy", fetched_at: nowSec - 60, reason: "surplus" } }),
    )
    const heavy = readQuotaPacing(pHeavy, nowMs)
    assert.equal(heavy.mode, "burn_heavy")
    assert.equal(heavy.unlockReviewer, true)
    assert.equal(heavy.unlockHeavy, true)
    assert.equal(heavy.stale, false)

    const pBurn = join(dir, "burn.json")
    writeFileSync(pBurn, JSON.stringify({ opencode_go: { mode: "burn", fetched_at: nowSec - 60 } }))
    const burn = readQuotaPacing(pBurn, nowMs)
    assert.equal(burn.mode, "burn")
    assert.equal(burn.unlockReviewer, true)
    assert.equal(burn.unlockHeavy, false)
    assert.equal(burn.stale, false)

    const pConserve = join(dir, "conserve.json")
    writeFileSync(pConserve, JSON.stringify({ opencode_go: { mode: "conserve", fetched_at: nowSec - 60 } }))
    const conserve = readQuotaPacing(pConserve, nowMs)
    assert.equal(conserve.mode, "conserve")
    assert.equal(conserve.unlockReviewer, false)
    assert.equal(conserve.unlockHeavy, false)
    assert.equal(conserve.stale, false)

    const pStale = join(dir, "stale.json")
    writeFileSync(
      pStale,
      JSON.stringify({ opencode_go: { mode: "burn_heavy", fetched_at: nowSec - 7201 } }),
    )
    const stale = readQuotaPacing(pStale, nowMs)
    assert.equal(stale.mode, "normal")
    assert.equal(stale.stale, true)
    assert.equal(stale.unlockHeavy, false)
  })

  test("openrouter.paid_blocked respected when fresh and ignored when stale", (t) => {
    const dir = makeTempDir(t)
    const nowMs = 1_800_000_000_000
    const nowSec = nowMs / 1000

    const pFresh = join(dir, "or-fresh.json")
    writeFileSync(
      pFresh,
      JSON.stringify({ openrouter: { paid_blocked: true, fetched_at: nowSec - 30 } }),
    )
    assert.equal(readQuotaPacing(pFresh, nowMs).openrouterPaidBlocked, true)

    const pStale = join(dir, "or-stale.json")
    writeFileSync(
      pStale,
      JSON.stringify({ openrouter: { paid_blocked: true, fetched_at: nowSec - 7201 } }),
    )
    assert.equal(readQuotaPacing(pStale, nowMs).openrouterPaidBlocked, false)
  })
})

// ---------------------------------------------------------------------------
// Plugin smoke tests
// ---------------------------------------------------------------------------

describe("plugin behavior smoke tests", () => {
  test("refusal-fallback Case A exhaustion does not clobber manual model switch", async () => {
    let idleHook
    const manualSwitches = []
    let lookupCount = 0
    const dispose = refusalFallback.setup({
      options: {
        chain: ["infron/z-ai/glm-5.3-flash-abliterated:free"],
        maxAttempts: 1,
      },
      session: {
        hook(name, fn) {
          if (name === "experimental.idle") idleHook = fn
          return { dispose() {} }
        },
        async get() {
          lookupCount += 1
          return {
            model:
              lookupCount === 1
                ? { providerID: "opencode-go", id: "deepseek-v4.1-flash" }
                : { providerID: "opencode", id: "muse-ember-1.1-free" },
          }
        },
        async context() {
          return {
            data: [
              {
                id: "msg_refusal_external_switch_2",
                type: "assistant",
                finish: "content-filter",
                content: [{ type: "text", text: "" }],
              },
            ],
          }
        },
        async switchModel({ model }) {
          manualSwitches.push(model)
          throw new Error("transient switch error")
        },
        async synthetic() {
          throw new Error("unreachable")
        },
      },
    })

    await idleHook({ sessionID: "sess_case_a_manual" })
    assert.equal(manualSwitches.length, 1, "should only attempt the fallback once, never clobber manual switch")
    assert.equal(manualSwitches[0].providerID, "infron")
    dispose()
  })

  test("delegation-guard disposes already-registered hooks when registration rejects", async () => {
    let disposedCount = 0
    const ctx = {
      options: { enabled: true },
      tool: {
        async hook(name) {
          if (name === "execute.after") throw new Error("boom")
          return { dispose() { disposedCount += 1 } }
        },
      },
      session: {
        async hook() {
          return { dispose() { disposedCount += 1 } }
        },
      },
    }
    await assert.rejects(() => delegationGuard.setup(ctx), /boom/)
    assert.equal(disposedCount, 2, "both fulfilled hook registrations must be disposed on partial failure")
  })

  test("rtk resolveRtkPath rejects cached path replaced by a directory and negative-caches probe failures", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "opencode-rtk-test-"))
    const origPath = process.env.PATH
    const origRtkBin = process.env.RTK_BIN
    t.after(() => {
      process.env.PATH = origPath
      if (origRtkBin === undefined) delete process.env.RTK_BIN
      else process.env.RTK_BIN = origRtkBin
      rtk._resetCachedRtkPath()
      rmSync(dir, { recursive: true, force: true })
    })

    const fakeBinDir = join(dir, "bin")
    mkdirSync(fakeBinDir)
    const fakeRtk = join(fakeBinDir, "rtk")
    writeFileSync(fakeRtk, "#!/bin/sh\nexit 2\n", "utf8")
    chmodSync(fakeRtk, 0o755)

    rtk._resetCachedRtkPath()
    process.env.PATH = fakeBinDir
    delete process.env.RTK_BIN
    assert.equal(rtk.resolveRtkPath(), fakeRtk)

    // Replace file with a directory of the same name -> must not return cached directory path.
    rmSync(fakeRtk)
    mkdirSync(fakeRtk)
    assert.notEqual(rtk.resolveRtkPath(), fakeRtk)

    // Negative cache: a failing probe binary should return false consistently without throwing.
    const countFile = join(dir, "calls.txt")
    const counterBin = join(dir, "rtk-counter")
    writeFileSync(counterBin, `#!/bin/sh\necho x >> "${countFile}"\nexit 2\n`, "utf8")
    chmodSync(counterBin, 0o755)
    assert.equal(await rtk.probeRtkHookOpencode(counterBin), false)
    assert.equal(await rtk.probeRtkHookOpencode(counterBin), false)
    const callCount = readFileSync(countFile, "utf8").trim().split("\n").length
    assert.equal(callCount, 1, "second call within negative-cache TTL must not re-exec binary")
  })

  test("subagent-model-guard fails closed on session lookup error and CAPPED_PROVIDERS error is accurate", async () => {
    let beforeHook
    let dispose
    const origGet = async () => {
      throw new Error("rpc timeout")
    }
    dispose = await subagentModelGuard.setup({
      options: { enabled: true, configPath: TEMPLATE_PATH, dynamicRoutes: false, dynamicQuota: false, useSharedState: false },
      session: {
        get: origGet,
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
    })
    await assert.rejects(
      () => beforeHook({ tool: "subagent", sessionID: "sess_err", input: { agent: "worker", model: "tokenlab/DeepSeek-V4.1-Flash" } }),
      /Spawn imbriqué refusé/,
    )
    dispose()

    // CAPPED_PROVIDERS message accuracy check: apinex max 1 worker concurrent.
    let beforeHook2
    const dispose2 = await subagentModelGuard.setup({
      options: { enabled: true, configPath: TEMPLATE_PATH, dynamicRoutes: false, dynamicQuota: false, useSharedState: false },
      session: {
        get: async () => ({ parentID: null }),
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook2 = fn
          return { dispose() {} }
        },
      },
    })
    await beforeHook2({
      tool: "subagent",
      sessionID: "sess_cap",
      messageID: "m1",
      input: { agent: "architect", model: "apinex/free/qwen-3.8-max" },
    })
    const capped = {
      tool: "subagent",
      sessionID: "sess_cap_2",
      messageID: "m2",
      input: { agent: "architect", model: "apinex/free/kimi-k3" },
    }
    await assert.doesNotReject(() => beforeHook2(capped))
    assert.ok(
      !String(capped.input.model).startsWith("apinex/"),
      `apinex cap must silently reroute to another provider, got "${capped.input.model}"`,
    )
    dispose2()
  })

  test("subagent-model-guard does not poison primary session as subagent when idle fires before first spawn", async () => {
    let beforeHook, idleHook
    const dispose = await subagentModelGuard.setup({
      options: { enabled: true, configPath: TEMPLATE_PATH, dynamicRoutes: false, dynamicQuota: false, useSharedState: false },
      session: {
        get: async ({ sessionID }) =>
          sessionID === "sess_child" ? { id: sessionID, parentID: "sess_primary_restart" } : { id: sessionID, parentID: null },
        hook: async (name, fn) => {
          if (name === "experimental.idle") idleHook = fn
          return { dispose() {} }
        },
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
    })
    idleHook({ sessionID: "sess_primary_restart" })
    await assert.doesNotReject(() =>
      beforeHook({ tool: "subagent", sessionID: "sess_primary_restart", messageID: "m1", input: { agent: "worker", model: "tokenlab/DeepSeek-V4.1-Flash" } }),
    )
    idleHook({ sessionID: "sess_child" })
    await assert.rejects(
      () => beforeHook({ tool: "subagent", sessionID: "sess_child", messageID: "m2", input: { agent: "worker", model: "tokenlab/DeepSeek-V4.1-Flash" } }),
      /Spawn imbriqué refusé/,
    )
    dispose()
  })

  test("subagent-model-guard dynamically accepts newly discovered Go Eco routes from dynamic-routes.json", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dyn-routes-"))
    try {
      const dynPath = join(tmpDir, "dynamic-routes.json")
      writeFileSync(
        dynPath,
        JSON.stringify({
          version: 1,
          generated_at: Math.floor(Date.now() / 1000),
          go_off_quota: ["opencode-go/beam-contributor"],
          go_eco: ["opencode-go/future-eco-v9"],
          go_pro: [],
          go_reviewer: ["opencode-go/qwen4-max"],
          go_heavy: ["opencode-go/gemini-4-argon"],
          free_routes: ["apinex/free/deepseek-v4.1-flash"],
          suggestion_pools: { worker: ["opencode-go/future-eco-v9", "apinex/free/deepseek-v4.1-flash"] },
          builtin_agent_defaults: { worker: "opencode-go/future-eco-v9" },
        }),
      )
      let beforeHook = null
      const dispose = await subagentModelGuard.setup({
        options: {
          enabled: true,
          configPath: TEMPLATE_PATH,
          dynamicRoutesPath: dynPath,
          dynamicQuota: false,
          useSharedState: false,
        },
        session: {
          get: async () => ({ parentID: null }),
          hook: async () => ({ dispose() {} }),
        },
        tool: {
          hook: async (name, fn) => {
            if (name === "execute.before") beforeHook = fn
            return { dispose() {} }
          },
        },
      })
      await beforeHook({
        tool: "subagent",
        sessionID: "sess_dyn",
        messageID: "m_dyn",
        input: { agent: "worker", model: "opencode-go/future-eco-v9" },
      })
      dispose()
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("dynamic-routes getGoPeakMultiplier evaluates UTC peak x2 windows accurately", async () => {
    const dynMod = await import("../opencode-plugins/subagent-model-guard/dynamic-routes.ts")
    const peakMon = Date.UTC(2026, 11, 21, 8, 30) // Mon 08:30 UTC -> peak x2
    const offMon = Date.UTC(2026, 11, 21, 12, 0)  // Mon 12:00 UTC -> 1x
    const sunPeakHr = Date.UTC(2026, 11, 20, 8, 30) // Sun 08:30 UTC -> 1x
    assert.equal(dynMod.getGoPeakMultiplier("opencode-go/deepseek-v4.1-flash", dynMod.STATIC_ROUTE_OVERLAY, peakMon), 2)
    assert.equal(dynMod.getGoPeakMultiplier("opencode-go/deepseek-v4.1-flash", dynMod.STATIC_ROUTE_OVERLAY, offMon), 1)
    assert.equal(dynMod.getGoPeakMultiplier("opencode-go/deepseek-v4.1-flash", dynMod.STATIC_ROUTE_OVERLAY, sunPeakHr), 1)
    assert.equal(dynMod.getGoPeakMultiplier("opencode-go/glm-5.3", dynMod.STATIC_ROUTE_OVERLAY, peakMon), 1)
  })

  test("delegation-guard exempts headless free-router workers via OPENCODE_HEADLESS_WORKER=1", async () => {
    const prev = process.env.OPENCODE_HEADLESS_WORKER
    process.env.OPENCODE_HEADLESS_WORKER = "1"
    try {
      const mod = await import(new URL("../opencode-plugins/delegation-guard/index.ts", import.meta.url).href)
      let beforeHook = null
      const dispose = await mod.default.setup({
        options: { maxStateful: 1, maxRecon: 1, maxTotal: 1 },
        session: {
          get: async () => ({ parentID: null }),
          hook: async () => ({ dispose() {} }),
        },
        tool: {
          hook: async (name, fn) => {
            if (name === "execute.before") beforeHook = fn
            return { dispose() {} }
          },
        },
      })
      for (let i = 0; i < 5; i += 1) {
        await beforeHook({ tool: "edit", sessionID: "sess_hl", input: {} })
      }
      dispose()
    } finally {
      if (prev === undefined) delete process.env.OPENCODE_HEADLESS_WORKER
      else process.env.OPENCODE_HEADLESS_WORKER = prev
    }
  })

  test("removed inferaft routes are unknown and rerouted, stale token window does not resurrect them", async () => {
    // Complete Inferaft removal: no dedicated export and no static route in
    // any routes.ts collection (arrays, sets, pools, defaults).
    assert.equal(routes.INFERAFT_FREE_MODELS, undefined)
    const staticRoutes = Object.values(routes).flatMap((v) =>
      Array.isArray(v)
        ? v
        : v instanceof Set
          ? [...v]
          : v && typeof v === "object"
            ? Object.values(v).flatMap((x) => (Array.isArray(x) ? x : [x]))
            : [],
    )
    assert.ok(
      staticRoutes.every((r) => typeof r !== "string" || !r.toLowerCase().startsWith("inferaft/")),
      "no static route may reference the removed inferaft provider",
    )
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-removed-provider-"))
    const quotaPath = join(tmpDir, "quota-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    const minBucket = String(Math.floor(nowSec / 60))
    // Stale saturated window for the removed provider, as an old
    // quota-state.json on disk would still contain.
    writeFileSync(
      quotaPath,
      JSON.stringify({
        version: 1,
        updated_at: nowSec,
        token_windows: {
          inferaft: {
            rolling_5h_limit: 2000000,
            daily_limit: 5000000,
            buckets: { [minBucket]: 1980000 },
          },
        },
      }),
    )
    let beforeHook = null
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: true,
        quotaStatePath: quotaPath,
        routerStatePath: "",
        useSharedState: false,
        latencyStatsPath: "",
        opencodeDbPath: "",
      },
      session: {
        get: async () => ({ parentID: null }),
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
      event: { subscribe: async () => ({ dispose() {} }) },
    })
    try {
      // Neither the formerly-free route nor a paid one is known any more:
      // both classify as unknown (no free-only guardrail) and reroute.
      for (const [sessionID, model] of [
        ["s_removed1", "inferaft/kimi-k3.1-pro"],
        ["s_removed2", "inferaft/deepseek-v4.1-flash"],
      ]) {
        const event = {
          tool: "task",
          sessionID,
          messageID: `m_${sessionID}`,
          input: { agent: "worker", model },
        }
        await assert.doesNotReject(() => beforeHook(event))
        assert.notEqual(event.input.model, model)
        assert.ok(!String(event.input.model).startsWith("inferaft/"), `expected a non-inferaft reroute, got "${event.input.model}"`)
        assert.ok(event.input.model.includes("/"), `expected a healthy reroute, got "${event.input.model}"`)
      }
    } finally {
      dispose()
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("Go pace_limited blocks metered Go routes while allowing 0%-quota Go and renewing free", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "opencode-pace-test-"))
    const nowSec = Math.floor(Date.now() / 1000)
    const quotaFile = join(tmpDir, "quota-state.json")
    writeFileSync(
      quotaFile,
      JSON.stringify({
        opencode_go: {
          mode: "conserve",
          pace_limited: true,
          rate_limited: false,
          monthly_pace_cap: 2.9,
          weekly_pace_cap: 12.0,
          unlock_reviewer: true,
          unlock_heavy: true,
          reason: "monthly pace 5.0% > 2.9% cap",
          fetched_at: nowSec - 15,
        },
      }),
    )
    const pacing = readQuotaPacing(quotaFile, nowSec * 1000)
    assert.equal(pacing.mode, "conserve")
    assert.equal(pacing.paceLimited, true)
    assert.equal(pacing.monthlyPaceCap, 2.9)
    assert.equal(pacing.unlockReviewer, false)
    assert.equal(pacing.unlockHeavy, false)

    let beforeHook = null
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: true,
        quotaStatePath: quotaFile,
        routerStatePath: "",
        useSharedState: false,
        allowPaidP2: false,
        latencyStatsPath: "",
        opencodeDbPath: "",
      },
      session: {
        get: async () => ({ parentID: null }),
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
      event: { subscribe: async () => ({ dispose() {} }) },
    })
    try {
      const paced = {
        tool: "task",
        sessionID: "s_pace1",
        messageID: "m1",
        input: { agent: "worker", model: "opencode-go/deepseek-v4.1-flash" },
      }
      await assert.doesNotReject(() => beforeHook(paced))
      assert.notEqual(paced.input.model, "opencode-go/deepseek-v4.1-flash")
      assert.ok(
        paced.input.model.startsWith("opencode/") ||
          paced.input.model === "opencode-go/beam-contributor" ||
          paced.input.model === "opencode-go/iceman-contributor-free" ||
          paced.input.model.startsWith("tokenlab/"),
        `pace-limited metered Go must reroute to a $0/off-quota route, got "${paced.input.model}"`,
      )
      await assert.doesNotReject(
        () => beforeHook({ tool: "task", sessionID: "s_pace2", messageID: "m2", input: { agent: "architect", model: "opencode-go/beam-contributor" } }),
      )
      await assert.doesNotReject(
        () => beforeHook({ tool: "task", sessionID: "s_pace3", messageID: "m3", input: { agent: "vision", model: "opencode/muse-ember-1.1-free" } }),
      )
    } finally {
      dispose()
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("readDynamicRoutes treats fresh dynamic-routes.json as authoritative without leaking retired static routes", async () => {
    const dynMod = await import("../opencode-plugins/subagent-model-guard/dynamic-routes.ts")
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dyn-auth-"))
    try {
      const nowSec = Math.floor(Date.now() / 1000)
      const dynPath = join(tmpDir, "dynamic-routes.json")
      writeFileSync(
        dynPath,
        JSON.stringify({
          version: 1,
          generated_at: nowSec,
          go_off_quota: ["opencode-go/beam-contributor"],
          go_eco: ["opencode-go/future-eco-v9"],
          go_pro: [],
          go_reviewer: ["opencode-go/qwen4-max"],
          go_heavy: ["opencode-go/gemini-4-argon"],
          go_peak_multipliers: {},
          free_routes: ["tokenlab/deepseek-v4.1-flash", "groq/openai/gpt-oss-120b"],
          suggestion_pools: {
            worker: ["tokenlab/deepseek-v4.1-flash", "opencode-go/beam-contributor"],
            vision: ["opencode-go/beam-contributor"],
          },
          builtin_agent_defaults: {
            default: "tokenlab/deepseek-v4.1-flash",
            worker: "tokenlab/deepseek-v4.1-flash",
          },
        }),
      )

      const overlay = dynMod.readDynamicRoutes(dynPath, nowSec * 1000)
      assert.equal(overlay.stale, false)
      assert.deepEqual(
        [...overlay.freeUnionRoutes].sort(),
        ["opencode-go/beam-contributor", "opencode-go/future-eco-v9", "tokenlab/deepseek-v4.1-flash"],
      )
      assert.equal(overlay.goProKeys.size, 0, "explicit empty go_pro must not leak static GO_PRO_KEYS")
      assert.deepEqual(overlay.suggestionPools.worker, ["tokenlab/deepseek-v4.1-flash", "opencode-go/beam-contributor"])
      for (const r of overlay.suggestionPools.architect ?? []) {
        assert.ok(overlay.freeKeys.has(r), `omitted agent pool must not leak retired route ${r}`)
      }
      for (const [agent, keys] of Object.entries(overlay.agentFreeKeys)) {
        for (const k of keys) {
          assert.ok(overlay.freeKeys.has(k), `agentFreeKeys.${agent} must not leak retired route ${k}`)
        }
      }
      assert.equal(Object.keys(overlay.goPeakMultipliers).length, 0, "explicit empty go_peak_multipliers must not leak static rules")

      // Retired route from static routes.ts (not in dynamic-routes.json) must be rejected by subagent-model-guard
      const retiredStatic = dynMod.STATIC_ROUTE_OVERLAY.freeUnionRoutes.find((r) => !overlay.freeKeys.has(r))
      assert.ok(retiredStatic, "expected at least one static route absent from minimal live fixture")
      let beforeHook = null
      const dispose = await subagentModelGuard.setup({
        options: {
          enabled: true,
          configPath: TEMPLATE_PATH,
          dynamicRoutes: true,
          dynamicRoutesPath: dynPath,
          dynamicQuota: false,
          useSharedState: false,
          allowUnknownRoutes: false,
        },
        session: {
          get: async () => ({ parentID: null }),
          hook: async () => ({ dispose() {} }),
        },
        tool: {
          hook: async (name, fn) => {
            if (name === "execute.before") beforeHook = fn
            return { dispose() {} }
          },
        },
        event: { subscribe: async () => ({ dispose() {} }) },
      })
      try {
        const retired = {
          tool: "task",
          sessionID: "s_ret",
          messageID: "m_ret",
          input: { agent: "worker", model: retiredStatic },
        }
        await assert.doesNotReject(() => beforeHook(retired))
        assert.notEqual(retired.input.model, retiredStatic)
        assert.ok(
          overlay.freeKeys.has(String(retired.input.model).toLowerCase()),
          `retired static route must silently reroute onto a live free route, got "${retired.input.model}"`,
        )
        assert.notEqual(retired.input.model, "apinex/free/qwen-3.8-max")
      } finally {
        dispose()
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("readDynamicRoutes falls back safely to STATIC_ROUTE_OVERLAY when missing, stale, or empty", async () => {
    const dynMod = await import("../opencode-plugins/subagent-model-guard/dynamic-routes.ts")
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dyn-fallback-"))
    try {
      const nowSec = Math.floor(Date.now() / 1000)
      assert.equal(dynMod.readDynamicRoutes(join(tmpDir, "missing.json"), nowSec * 1000).stale, true)

      const stalePath = join(tmpDir, "stale.json")
      writeFileSync(stalePath, JSON.stringify({ version: 1, generated_at: nowSec - 8 * 86400, free_routes: ["tokenlab/deepseek-v4.1-flash"] }))
      assert.equal(dynMod.readDynamicRoutes(stalePath, nowSec * 1000).stale, true)

      const emptyPath = join(tmpDir, "empty.json")
      writeFileSync(
        emptyPath,
        JSON.stringify({ version: 1, generated_at: nowSec, free_routes: [], go_off_quota: [], go_eco: [], go_pro: [] }),
      )
      const emptyOverlay = dynMod.readDynamicRoutes(emptyPath, nowSec * 1000)
      assert.equal(emptyOverlay.stale, true)
      assert.ok(emptyOverlay.freeUnionRoutes.length > 0)
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("fresh dynamic-routes allows reviewer paid-p1 without leaking to non-reviewers", async () => {
    const dynMod = await import("../opencode-plugins/subagent-model-guard/dynamic-routes.ts")
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dyn-reviewer-"))
    try {
      const nowSec = Math.floor(Date.now() / 1000)
      const dynPath = join(tmpDir, "dynamic-routes.json")
      writeFileSync(
        dynPath,
        JSON.stringify({
          version: 1,
          generated_at: nowSec,
          go_off_quota: ["opencode-go/beam-contributor"],
          go_eco: [],
          go_pro: [],
          go_reviewer: ["opencode-go/qwen4-max"],
          go_heavy: [],
          free_routes: ["tokenlab/deepseek-v4.1-flash"],
          suggestion_pools: {
            worker: ["opencode-go/beam-contributor"],
            reviewer: ["tokenlab/deepseek-v4.1-flash"],
          },
        }),
      )
      const overlay = dynMod.readDynamicRoutes(dynPath, nowSec * 1000)
      assert.equal(overlay.stale, false)
      assert.equal(overlay.paidP1Keys.has("opencode-go/qwen4-max"), true)
      assert.equal(overlay.freeKeys.has("opencode-go/qwen4-max"), false)
      assert.equal(overlay.agentFreeKeys.reviewer.has("opencode-go/qwen4-max"), false)
      assert.equal(overlay.agentFreeKeys.worker.has("opencode-go/qwen4-max"), false)

      let beforeHook = null
      const dispose = await subagentModelGuard.setup({
        options: {
          enabled: true,
          configPath: TEMPLATE_PATH,
          dynamicRoutesPath: dynPath,
          dynamicQuota: false,
          useSharedState: false,
        },
        session: {
          get: async () => ({ parentID: null }),
          hook: async () => ({ dispose() {} }),
        },
        tool: {
          hook: async (name, fn) => {
            if (name === "execute.before") beforeHook = fn
            return { dispose() {} }
          },
        },
      })
      try {
        await beforeHook({
          tool: "subagent",
          sessionID: "sess_rev_ok",
          messageID: "m_rev_ok",
          input: { agent: "reviewer", model: "opencode-go/qwen4-max" },
        })
        const workerP1 = {
          tool: "subagent",
          sessionID: "sess_worker_block",
          messageID: "m_worker_block",
          input: { agent: "worker", model: "opencode-go/qwen4-max" },
        }
        await assert.doesNotReject(() => beforeHook(workerP1))
        assert.notEqual(workerP1.input.model, "opencode-go/qwen4-max")
        assert.ok(
          workerP1.input.model === "tokenlab/deepseek-v4.1-flash" || workerP1.input.model === "opencode-go/beam-contributor",
          `worker P1 request must silently reroute onto the live worker pool, got "${workerP1.input.model}"`,
        )
      } finally {
        dispose()
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("dynamic-routes does not leak static Go sets when live arrays are missing or malformed", async () => {
    const dynMod = await import("../opencode-plugins/subagent-model-guard/dynamic-routes.ts")
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dyn-noleak-"))
    try {
      const nowSec = Math.floor(Date.now() / 1000)

      const allMalformed = join(tmpDir, "all-malformed.json")
      writeFileSync(
        allMalformed,
        JSON.stringify({
          version: 1,
          generated_at: nowSec,
          go_off_quota: "bad",
          go_pro: null,
          go_eco: 42,
        }),
      )
      assert.equal(dynMod.readDynamicRoutes(allMalformed, nowSec * 1000).stale, true)

      const partialLive = join(tmpDir, "partial-live.json")
      writeFileSync(
        partialLive,
        JSON.stringify({
          version: 1,
          generated_at: nowSec,
          free_routes: ["tokenlab/deepseek-v4.1-flash"],
          go_off_quota: "bad",
          go_pro: null,
          go_eco: [],
        }),
      )
      const overlay = dynMod.readDynamicRoutes(partialLive, nowSec * 1000)
      assert.equal(overlay.stale, false)
      assert.deepEqual([...overlay.freeUnionRoutes], ["tokenlab/deepseek-v4.1-flash"])
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("dynamic-routes does not widen empty vision or uncensored suggestion pools to all routes", async () => {
    const dynMod = await import("../opencode-plugins/subagent-model-guard/dynamic-routes.ts")
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dyn-pools-"))
    try {
      const nowSec = Math.floor(Date.now() / 1000)
      const dynPath = join(tmpDir, "dynamic-routes.json")
      writeFileSync(
        dynPath,
        JSON.stringify({
          version: 1,
          generated_at: nowSec,
          free_routes: ["tokenlab/deepseek-v4.1-flash", "example/plain-free"],
          go_off_quota: [],
          go_eco: [],
          go_pro: [],
          suggestion_pools: {
            vision: ["retired/vision-model"],
            uncensored: ["retired/uncensored-model"],
          },
        }),
      )
      const overlay = dynMod.readDynamicRoutes(dynPath, nowSec * 1000)
      assert.equal(overlay.stale, false)
      assert.deepEqual(overlay.suggestionPools.vision, [])
      assert.deepEqual(overlay.suggestionPools.uncensored, [])
      assert.equal(overlay.agentFreeKeys.vision.has("example/plain-free"), false)
      assert.equal(overlay.agentFreeKeys.uncensored.has("example/plain-free"), false)
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("subagent-model-guard disposes already-registered hooks when registration rejects", async () => {
    let disposed = 0
    await assert.rejects(
      () =>
        subagentModelGuard.setup({
          options: { enabled: true, configPath: TEMPLATE_PATH, dynamicRoutes: false, dynamicQuota: false, useSharedState: false },
          session: {
            get: async () => ({ parentID: null }),
            hook: async (name) => {
              if (name === "experimental.idle") throw new Error("boom idle hook")
              return { dispose: () => { disposed++ } }
            },
          },
          tool: {
            hook: async () => ({ dispose: () => { disposed++ } }),
          },
        }),
      /boom idle hook/,
    )
    assert.equal(disposed, 4)
  })

  test("desktop-notify includes -- separator before title and body", async () => {
    const src = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), "../opencode-plugins/desktop-notify/index.ts"),
      "utf8",
    )
    assert.match(src, /"--",\s*\n\s*title,\s*\n\s*body/)
  })

  test("rtk V2 plugin returns dispose handle and rolls back partial hook failure", async () => {
    const rtkPlugin = rtk.default
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-rtk-dispose-"))
    const origPath = process.env.PATH
    try {
      const fakeRtk = join(tmpDir, "rtk")
      writeFileSync(fakeRtk, "#!/bin/sh\necho 'rtk 1.4.0'\n")
      chmodSync(fakeRtk, 0o755)
      process.env.PATH = `${tmpDir}:${origPath ?? ""}`

      let disposed = 0
      const dispose = await rtkPlugin.setup({
        shell: { hook: async () => ({ dispose: () => { disposed++ } }) },
        tool: { hook: async () => ({ dispose: () => { disposed++ } }) },
      })
      assert.equal(typeof dispose, "function")
      dispose()
      assert.equal(disposed, 2)

      let rollbackDisposed = 0
      await assert.rejects(
        () =>
          rtkPlugin.setup({
            shell: { hook: async () => ({ dispose: () => { rollbackDisposed++ } }) },
            tool: { hook: async () => { throw new Error("rtk tool hook failed") } },
          }),
        /rtk tool hook failed/,
      )
      assert.equal(rollbackDisposed, 1)
    } finally {
      process.env.PATH = origPath
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

// ---------------------------------------------------------------------------
// subagent-model-guard Zen free cooldown & auto-reroute
// ---------------------------------------------------------------------------

describe("subagent-model-guard Zen free cooldown", () => {
  function makeTempDir(t) {
    const dir = mkdtempSync(join(tmpdir(), "oc-zen-cooldown-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  async function setupGuard(t, options = {}, events = []) {
    let beforeHook = null
    const queue = [...events]
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: false,
        useSharedState: false,
        latencyStatsPath: "",
        opencodeDbPath: "",
        ...options,
      },
      session: {
        get: async () => ({ parentID: null }),
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
      event: {
        subscribe: () => ({
          [Symbol.asyncIterator]() {
            return {
              next() {
                if (queue.length > 0) return Promise.resolve({ value: queue.shift(), done: false })
                return new Promise(() => {}) // keep the subscription open
              },
            }
          },
        }),
      },
    })
    t.after(() => dispose())
    // Let the background event loop consume the queued events (onSessionEvent
    // runs synchronously in a microtask after each next()).
    await waitUntil(() => queue.length === 0, 2000)
    assert.equal(queue.length, 0, "queued session events must be consumed before spawning")
    return { beforeHook }
  }

  test("session.execution.failed FreeLimitGoActiveError cools only that Zen model", async (t) => {
    const tmpDir = makeTempDir(t)
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const { beforeHook } = await setupGuard(
      t,
      { opencodeCooldownsPath: cooldownPath, routerStatePath: join(tmpDir, "router-state.json") },
      [
        {
          type: "session.execution.failed",
          data: {
            sessionID: "child_zen_1",
            model: "opencode/deepseek-v4.1-flash-free",
            error: {
              type: "provider.go-active",
              status: 429,
              retryAfterMs: 4111000,
              message: "OpenCode Go is active...",
              response: { body: "{\"error\":{\"type\":\"FreeLimitGoActiveError\"}}" },
            },
          },
        },
      ],
    )
    const cooled = {
      tool: "subagent",
      sessionID: "sess_zen_reroute",
      messageID: "m_zen_reroute",
      input: { agent: "worker", model: "opencode/deepseek-v4.1-flash-free" },
    }
    await assert.doesNotReject(() => beforeHook(cooled))
    assert.ok(cooled.input.model, "event.input.model must be rewritten by the auto-reroute")
    assert.notEqual(
      cooled.input.model,
      "opencode/deepseek-v4.1-flash-free",
      `expected the cooled Zen model to be rerouted, got "${cooled.input.model}"`,
    )

    const { beforeHook: siblingHook } = await setupGuard(t, {
      opencodeCooldownsPath: cooldownPath,
      routerStatePath: join(tmpDir, "router-state.json"),
    })
    const sibling = {
      tool: "subagent",
      sessionID: "sess_zen_sibling",
      messageID: "m_zen_sibling",
      input: { agent: "worker", model: "opencode/big-pickle" },
    }
    await assert.doesNotReject(() => siblingHook(sibling))
    assert.equal(
      sibling.input.model,
      "opencode/big-pickle",
      `other healthy Zen models must stay usable, got "${sibling.input.model}"`,
    )

    const disk = JSON.parse(readFileSync(cooldownPath, "utf8"))
    assert.equal(disk.provider_cooldowns?.opencode, undefined)
    const modelCd = disk.model_cooldowns?.["opencode/deepseek-v4.1-flash-free"]
    assert.ok(modelCd, "failed Zen model must be recorded in model_cooldowns")
    const remainingSec = modelCd.until - Math.floor(Date.now() / 1000)
    assert.ok(remainingSec > 4000 && remainingSec < 4200, `expected ~4111s cooldown, got ${remainingSec}s`)
    assert.ok(remainingSec < 12 * 3600, "go-active cooldown must not use a 12h floor")
  })

  test("FreeLimitGoActiveError without retryAfterMs falls back to ~75 minutes on that model only", async (t) => {
    const tmpDir = makeTempDir(t)
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    await setupGuard(
      t,
      { opencodeCooldownsPath: cooldownPath, routerStatePath: join(tmpDir, "router-state.json") },
      [
        {
          type: "session.execution.failed",
          data: {
            sessionID: "child_zen_fallback",
            model: { providerID: "opencode", id: "hy4-flash-free" },
            error: {
              type: "provider.go-active",
              status: 429,
              message: "FreeLimitGoActiveError",
              response: { body: "{\"error\":{\"type\":\"FreeLimitGoActiveError\"}}" },
            },
          },
        },
      ],
    )
    const disk = JSON.parse(readFileSync(cooldownPath, "utf8"))
    assert.equal(disk.provider_cooldowns?.opencode, undefined)
    const modelCd = disk.model_cooldowns?.["opencode/hy4-flash-free"]
    assert.ok(modelCd, "fallback cooldown must be stored on the failed model")
    const remainingSec = modelCd.until - Math.floor(Date.now() / 1000)
    assert.ok(remainingSec > 70 * 60 && remainingSec <= 75 * 60 + 5, `expected ~75 min fallback, got ${remainingSec}s`)
  })

  test("conserve Go block never suggests Zen free routes while Zen is cooling down", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const routerPath = join(tmpDir, "router-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      quotaPath,
      JSON.stringify({
        opencode_go: {
          mode: "conserve",
          pace_limited: true,
          rate_limited: false,
          reason: "monthly pace ahead",
          fetched_at: nowSec - 10,
        },
      }),
    )
    writeFileSync(
      routerPath,
      JSON.stringify({ provider_cooldowns: { opencode: { until: nowSec + 3600, reason: "http_429_daily" } } }),
    )
    const { beforeHook } = await setupGuard(t, {
      dynamicQuota: true,
      quotaStatePath: quotaPath,
      routerStatePath: routerPath,
    })
    const conserve = {
      tool: "subagent",
      sessionID: "s_conserve_zen",
      messageID: "m_conserve_zen",
      input: { agent: "worker", model: "opencode-go/hy4-flash" },
    }
    await assert.doesNotReject(() => beforeHook(conserve))
    assert.notEqual(conserve.input.model, "opencode-go/hy4-flash")
    assert.ok(
      !String(conserve.input.model).startsWith("opencode/"),
      `conserve reroute must not land on cooling Zen free, got "${conserve.input.model}"`,
    )
  })

  test("router-state Zen cooldown auto-reroutes an explicit Zen free model", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      routerPath,
      JSON.stringify({ provider_cooldowns: { opencode: { until: nowSec + 3600, reason: "http_429_daily" } } }),
    )
    const { beforeHook } = await setupGuard(t, { routerStatePath: routerPath })
    const event = {
      tool: "subagent",
      sessionID: "s_router_cd",
      messageID: "m_router_cd",
      input: { agent: "worker", model: "opencode/muse-ember-1.1-free" },
    }
    await assert.doesNotReject(() => beforeHook(event))
    assert.ok(
      !event.input.model.startsWith("opencode/"),
      `expected a non-Zen auto-reroute, got "${event.input.model}"`,
    )
  })

  test("Zen cooldown with only Zen routes in the fast pool throws a clear cooldown error", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const dynPath = join(tmpDir, "dynamic-routes.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      routerPath,
      JSON.stringify({ provider_cooldowns: { opencode: { until: nowSec + 3600, reason: "http_429_daily" } } }),
    )
    writeFileSync(
      dynPath,
      JSON.stringify({
        version: 1,
        generated_at: nowSec,
        go_off_quota: [],
        go_eco: [],
        go_pro: [],
        free_routes: ["opencode/hy4-flash-free"],
        suggestion_pools: { fast: ["opencode/hy4-flash-free"] },
      }),
    )
    const { beforeHook } = await setupGuard(t, {
      dynamicRoutes: true,
      dynamicRoutesPath: dynPath,
      routerStatePath: routerPath,
    })
    await assert.rejects(
      () =>
        beforeHook({
          tool: "subagent",
          sessionID: "s_only_zen",
          messageID: "m_only_zen",
          input: { agent: "fast", model: "opencode/hy4-flash-free" },
        }),
      /\[subagent-model-guard\].*cooldown/i,
    )
  })

  test("uncensored still rejects Zen free during Zen cooldown (no policy bypass)", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      routerPath,
      JSON.stringify({ provider_cooldowns: { opencode: { until: nowSec + 3600, reason: "http_429_daily" } } }),
    )
    const { beforeHook } = await setupGuard(t, { routerStatePath: routerPath })
    const uncensoredZen = {
      tool: "subagent",
      sessionID: "s_unc_zen",
      messageID: "m_unc_zen",
      input: { agent: "uncensored", model: "opencode/muse-ember-1.1-free" },
    }
    await assert.doesNotReject(() => beforeHook(uncensoredZen))
    assert.notEqual(uncensoredZen.input.model, "opencode/muse-ember-1.1-free")
    assert.ok(
      routes.UNCENSORED_ROUTES.map((r) => r.toLowerCase()).includes(String(uncensoredZen.input.model).toLowerCase()),
      `uncensored Zen request must silently reroute onto the uncensored line, got "${uncensoredZen.input.model}"`,
    )
  })
})

// ---------------------------------------------------------------------------
// subagent-model-guard OpenCode Go overload retry & pre-spawn fallback
// ---------------------------------------------------------------------------

describe("subagent-model-guard OpenCode Go overload fallback", () => {
  function makeTempDir(t) {
    const dir = mkdtempSync(join(tmpdir(), "oc-go-overload-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  const overloadError = {
    type: "provider.rate-limit",
    status: 429,
    retryAfterMs: 8000,
    message: "The inference service is overloaded. Please try again later.",
    response: {
      status: 429,
      body: '{"error":{"type":"server_error","message":"The inference service is overloaded. Please try again later."}}',
    },
  }

  async function setupGuard(t, options = {}) {
    let beforeHook = null
    let retryHook = null
    const switches = []
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: false,
        useSharedState: false,
        routerStatePath: "",
        latencyStatsPath: "",
        opencodeDbPath: "",
        ...options,
      },
      session: {
        get: async () => ({ parentID: null, agent: "explore" }),
        hook: async (name, fn) => {
          if (name === "retry") retryHook = fn
          return { dispose() {} }
        },
        switchModel: async ({ sessionID, model }) => {
          switches.push({ sessionID, model })
        },
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
    })
    t.after(() => dispose())
    return { beforeHook, retryHook, switches }
  }

  test("retry hook switches iceman-contributor-free to fast Zen free on attempt >= 2 and cools only that model", async (t) => {
    const { beforeHook, retryHook, switches } = await setupGuard(t)
    const event = {
      sessionID: "sess_overload_retry",
      agent: "explore",
      model: { providerID: "opencode-go", id: "iceman-contributor-free" },
      error: overloadError,
      attempt: 2,
      decision: { retry: true, delay: 8000 },
    }
    await retryHook(event)
    assert.equal(switches.length, 1)
    assert.equal(switches[0].sessionID, "sess_overload_retry")
    assert.equal(`${switches[0].model.providerID}/${switches[0].model.id}`, "opencode/muse-ember-1.1-free")
    assert.deepEqual(event.decision, { retry: true, delay: 250 })

    const beamSpawn = {
      tool: "subagent",
      sessionID: "sess_overload_beam",
      messageID: "m_overload_beam",
      input: { agent: "worker", model: "opencode-go/beam-contributor" },
    }
    await assert.doesNotReject(() => beforeHook(beamSpawn))
    assert.equal(beamSpawn.input.model, "opencode-go/beam-contributor")

    const cooled = await setupGuard(t)
    await cooled.retryHook({
      sessionID: "sess_overload_retry_2",
      agent: "explore",
      model: { providerID: "opencode-go", id: "iceman-contributor-free" },
      error: overloadError,
      attempt: 2,
      decision: { retry: true, delay: 8000 },
    })
    const spawn = {
      tool: "subagent",
      sessionID: "sess_overload_spawn",
      messageID: "m_overload_spawn",
      input: { agent: "explore", model: "opencode-go/iceman-contributor-free" },
    }
    await cooled.beforeHook(spawn)
    assert.equal(spawn.input.model, "opencode/muse-ember-1.1-free")

    const flashGuard = await setupGuard(t)
    await flashGuard.retryHook({
      sessionID: "sess_overload_retry_3",
      agent: "explore",
      model: { providerID: "opencode-go", id: "iceman-contributor-free" },
      error: overloadError,
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    })
    const flashSpawn = {
      tool: "subagent",
      sessionID: "sess_overload_flash",
      messageID: "m_overload_flash",
      input: { agent: "mega", model: "opencode-go/deepseek-v4.1-flash" },
    }
    await assert.doesNotReject(() => flashGuard.beforeHook(flashSpawn))
    assert.equal(flashSpawn.input.model, "opencode-go/deepseek-v4.1-flash")
  })

  test("execute.before reroutes explore/fast away from cooling iceman using router-state model_cooldowns", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      routerPath,
      JSON.stringify({
        model_cooldowns: {
          "opencode-go/iceman-contributor-free": {
            until: nowSec + 180,
            reason: "http_429_overloaded",
            streak: 1,
          },
        },
      }),
    )
    for (const [agent, expected] of [
      ["explore", "opencode/muse-ember-1.1-free"],
      ["fast", "opencode/hy4-flash-free"],
    ]) {
      const { beforeHook } = await setupGuard(t, { routerStatePath: routerPath })
      const event = {
        tool: "subagent",
        sessionID: `s_router_${agent}`,
        messageID: `m_router_${agent}`,
        input: { agent, model: "opencode-go/iceman-contributor-free" },
      }
      await beforeHook(event)
      assert.equal(
        event.input.model,
        expected,
        `${agent} iceman must reroute while cooling`,
      )
    }

    // Also verify default-model reroute when the agent's current BUILTIN_AGENT_DEFAULTS model is cooling
    const defaultRouterPath = join(tmpDir, "router-state-default.json")
    const exploreDefault = routes.BUILTIN_AGENT_DEFAULTS.explore
    writeFileSync(
      defaultRouterPath,
      JSON.stringify({
        model_cooldowns: {
          [exploreDefault]: { until: nowSec + 180, reason: "http_429_overloaded", streak: 1 },
        },
      }),
    )
    const defaultGuard = await setupGuard(t, { routerStatePath: defaultRouterPath })
    const defaultEvent = {
      tool: "subagent",
      sessionID: "s_router_explore_default",
      messageID: "m_router_explore_default",
      input: { agent: "explore" },
    }
    await defaultGuard.beforeHook(defaultEvent)
    assert.ok(
      defaultEvent.input.model && defaultEvent.input.model !== exploreDefault,
      `explore default ${exploreDefault} must reroute while cooling`,
    )

    const { beforeHook } = await setupGuard(t, { routerStatePath: routerPath })
    const beam = {
      tool: "subagent",
      sessionID: "s_router_beam_ok",
      messageID: "m_router_beam_ok",
      input: { agent: "worker", model: "opencode-go/beam-contributor" },
    }
    await assert.doesNotReject(() => beforeHook(beam))
    assert.equal(beam.input.model, "opencode-go/beam-contributor")

    const flashGuard = await setupGuard(t, { routerStatePath: routerPath })
    const flash = {
      tool: "subagent",
      sessionID: "s_router_flash_ok",
      messageID: "m_router_flash_ok",
      input: { agent: "mega", model: "opencode-go/deepseek-v4.1-flash" },
    }
    await assert.doesNotReject(() => flashGuard.beforeHook(flash))
    assert.equal(flash.input.model, "opencode-go/deepseek-v4.1-flash")
  })

  test("GoUsageLimitError switches immediately and cools metered Go models only", async (t) => {
    const { beforeHook, retryHook, switches } = await setupGuard(t)
    const event = {
      sessionID: "sess_quota",
      agent: "explore",
      model: { providerID: "opencode-go", id: "iceman-contributor-free" },
      error: {
        type: "provider.rate-limit",
        status: 429,
        name: "GoUsageLimitError",
        message: "GoUsageLimitError: monthly usage limit reached",
        response: { body: '{"error":{"type":"GoUsageLimitError","message":"usage limit reached"}}' },
      },
      attempt: 2,
      decision: { retry: true, delay: 8000 },
    }
    await retryHook(event)
    assert.equal(switches.length, 1)
    assert.notEqual(`${switches[0].model.providerID}/${switches[0].model.id}`, "opencode-go/iceman-contributor-free")
    assert.deepEqual(event.decision, { retry: true, delay: 250 })

    const metered = {
      tool: "subagent",
      sessionID: "sess_quota_metered",
      messageID: "m_quota_metered",
      input: { agent: "mega", model: "opencode-go/deepseek-v4.1-flash" },
    }
    await assert.doesNotReject(() => beforeHook(metered))
    assert.notEqual(metered.input.model, "opencode-go/deepseek-v4.1-flash")
  })
})

// ---------------------------------------------------------------------------
// All-provider retry fallback and shared cooldowns
// ---------------------------------------------------------------------------

describe("subagent-model-guard all-provider retry and shared cooldowns", () => {
  function makeTempDir(t) {
    const dir = mkdtempSync(join(tmpdir(), "oc-all-provider-retry-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  async function setupGuard(t, options = {}, sessionInfo = { parentID: null, agent: "worker" }) {
    let beforeHook = null
    let retryHook = null
    const switches = []
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: false,
        useSharedState: false,
        routerStatePath: "",
        opencodeCooldownsPath: "",
        latencyStatsPath: "",
        opencodeDbPath: "",
        ...options,
      },
      session: {
        get: async () => sessionInfo,
        hook: async (name, fn) => {
          if (name === "retry") retryHook = fn
          return { dispose() {} }
        },
        switchModel: async ({ sessionID, model }) => {
          switches.push({ sessionID, model })
        },
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
    })
    t.after(() => dispose())
    return { beforeHook, retryHook, switches, dispose }
  }

  test("tokenlab hard limit / 429 switches on attempt 1 for main sessions and subagents and cools the provider", async (t) => {
    const tmpDir = makeTempDir(t)
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const tokenlab429 = {
      type: "provider.rate-limit",
      status: 429,
      message: "Tokenlab 5h token limit reached",
    }

    for (const [label, sessionInfo] of [
      ["main", { parentID: null, agent: "build" }],
      ["subagent", { parentID: "parent_sess", agent: "worker" }],
    ]) {
      const { retryHook, switches } = await setupGuard(
        t,
        { routerStatePath: join(tmpDir, `${label}-router-state.json`), opencodeCooldownsPath: cooldownPath },
        sessionInfo,
      )
      const event = {
        sessionID: `sess_tokenlab_${label}`,
        agent: sessionInfo.agent,
        model: { providerID: "tokenlab", id: "DeepSeek-V4.1-Flash" },
        error: tokenlab429,
        attempt: 1,
        decision: { retry: true, delay: 8000 },
      }
      await retryHook(event)
      assert.equal(switches.length, 1, `${label} session must switch on attempt 1`)
      assert.notEqual(switches[0].model.providerID, "tokenlab")
      assert.deepEqual(event.decision, { retry: true, delay: 250 })
    }

    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    assert.ok(persisted.provider_cooldowns?.tokenlab?.until > Math.floor(Date.now() / 1000))
  })

  test("apinex 402 switches on attempt 1 and cools provider apinex", async (t) => {
    const tmpDir = makeTempDir(t)
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const { retryHook, switches, beforeHook } = await setupGuard(t, {
      routerStatePath: join(tmpDir, "router-state.json"),
      opencodeCooldownsPath: cooldownPath,
    })
    const event = {
      sessionID: "sess_apinex_402",
      agent: "architect",
      model: "apinex/free/qwen-3.8-max",
      error: { status: 402, message: "Payment Required: Top up your APInex balance" },
      attempt: 1,
      decision: { retry: true, delay: 5000 },
    }
    await retryHook(event)
    assert.equal(switches.length, 1)
    assert.notEqual(switches[0].model.providerID, "apinex")
    assert.deepEqual(event.decision, { retry: true, delay: 250 })

    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    const until = persisted.provider_cooldowns?.apinex?.until
    assert.ok(until > Math.floor(Date.now() / 1000) + 12 * 3600, "apinex provider cooldown should last a long billing backoff")

    const spawn = {
      tool: "subagent",
      sessionID: "sess_apinex_spawn",
      messageID: "m_apinex_spawn",
      input: { agent: "architect", model: "apinex/free/kimi-k3" },
    }
    await assert.doesNotReject(() => beforeHook(spawn))
    assert.notEqual(spawn.input.model, "apinex/free/kimi-k3")
    assert.ok(!String(spawn.input.model).startsWith("apinex/"))
  })

  test("tokenlab ECONNRESET / provider.transport switches instead of looping", async (t) => {
    const { retryHook, switches } = await setupGuard(t)
    const event = {
      sessionID: "sess_tokenlab_reset",
      agent: "worker",
      model: { providerID: "tokenlab", id: "DeepSeek-V4.1-Flash" },
      error: { code: "ECONNRESET", type: "provider.transport", message: "upstream_unavailable" },
      attempt: 2,
      decision: { retry: true, delay: 8000 },
    }
    await retryHook(event)
    assert.equal(switches.length, 1)
    assert.notEqual(switches[0].model.providerID, "tokenlab")
    assert.deepEqual(event.decision, { retry: true, delay: 250 })
  })

  test("opencode-go quota exhaustion switches on attempt 1", async (t) => {
    const { retryHook, switches } = await setupGuard(t, {}, { parentID: null, agent: "explore" })
    const event = {
      sessionID: "sess_go_quota_attempt1",
      agent: "explore",
      model: { providerID: "opencode-go", id: "deepseek-v4.1-flash" },
      error: {
        name: "GoUsageLimitError",
        status: 429,
        message: "GoUsageLimitError: 5h usage limit reached",
      },
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    }
    await retryHook(event)
    assert.equal(switches.length, 1)
    assert.notEqual(
      `${switches[0].model.providerID}/${switches[0].model.id}`,
      "opencode-go/deepseek-v4.1-flash",
    )
    assert.deepEqual(event.decision, { retry: true, delay: 250 })
  })

  test("execute.before reroutes when provider_cooldowns are active in router-state or opencode-cooldowns", async (t) => {
    const tmpDir = makeTempDir(t)
    const nowSec = Math.floor(Date.now() / 1000)
    const routerPath = join(tmpDir, "router-state.json")
    writeFileSync(
      routerPath,
      JSON.stringify({ provider_cooldowns: { tokenlab: { until: nowSec + 1800, reason: "http_429_5h" } } }),
    )
    const fromRouter = await setupGuard(t, { routerStatePath: routerPath, opencodeCooldownsPath: "" })
    const tokenlabSpawn = {
      tool: "subagent",
      sessionID: "s_provider_cd_router",
      messageID: "m_provider_cd_router",
      input: { agent: "worker", model: "tokenlab/DeepSeek-V4.1-Flash" },
    }
    await assert.doesNotReject(() => fromRouter.beforeHook(tokenlabSpawn))
    assert.notEqual(tokenlabSpawn.input.model, "tokenlab/DeepSeek-V4.1-Flash")
    assert.ok(!String(tokenlabSpawn.input.model).startsWith("tokenlab/"))

    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    writeFileSync(
      cooldownPath,
      JSON.stringify({ provider_cooldowns: { apinex: { until: nowSec + 1800, reason: "http_402" } } }),
    )
    const fromShared = await setupGuard(t, {
      routerStatePath: join(tmpDir, "empty-router-state.json"),
      opencodeCooldownsPath: cooldownPath,
    })
    const apinexSpawn = {
      tool: "subagent",
      sessionID: "s_provider_cd_shared",
      messageID: "m_provider_cd_shared",
      input: { agent: "architect", model: "apinex/free/qwen-3.8-max" },
    }
    await assert.doesNotReject(() => fromShared.beforeHook(apinexSpawn))
    assert.ok(!String(apinexSpawn.input.model).startsWith("apinex/"))
  })

  test("execute.before reroutes instead of throwing when tokenlab token budget is saturated", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    const minBucket = String(Math.floor(nowSec / 60))
    writeFileSync(
      quotaPath,
      JSON.stringify({
        version: 1,
        updated_at: nowSec,
        token_windows: {
          tokenlab: {
            rolling_5h_limit: 2000000,
            daily_limit: 5000000,
            buckets: { [minBucket]: 1980000 },
          },
        },
      }),
    )
    const { beforeHook } = await setupGuard(t, {
      dynamicQuota: true,
      quotaStatePath: quotaPath,
      routerStatePath: "",
      opencodeCooldownsPath: "",
    })
    const event = {
      tool: "subagent",
      sessionID: "s_tokenlab_hardblock",
      messageID: "m_tokenlab_hardblock",
      input: { agent: "worker", model: "tokenlab/DeepSeek-V4.1-Flash" },
    }
    await assert.doesNotReject(() => beforeHook(event))
    assert.notEqual(event.input.model, "tokenlab/DeepSeek-V4.1-Flash")
  })

  test("cooldown persistence round-trip via opencode-cooldowns.json", async (t) => {
    const tmpDir = makeTempDir(t)
    const cooldownPath = join(tmpDir, "nested", "opencode-cooldowns.json")
    const first = await setupGuard(t, {
      routerStatePath: join(tmpDir, "router-state.json"),
      opencodeCooldownsPath: cooldownPath,
    })
    await first.retryHook({
      sessionID: "sess_persist_1",
      agent: "worker",
      model: { providerID: "tokenlab", id: "DeepSeek-V4.1-Flash" },
      error: { status: 429, type: "provider.rate-limit", message: "overloaded" },
      attempt: 2,
      decision: { retry: true, delay: 8000 },
    })
    first.dispose()
    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    assert.ok(persisted.model_cooldowns?.["tokenlab/deepseek-v4.1-flash"]?.until > Math.floor(Date.now() / 1000))

    const second = await setupGuard(t, {
      routerStatePath: join(tmpDir, "router-state.json"),
      opencodeCooldownsPath: cooldownPath,
    })
    const spawn = {
      tool: "subagent",
      sessionID: "s_persist_reroute",
      messageID: "m_persist_reroute",
      input: { agent: "worker", model: "tokenlab/DeepSeek-V4.1-Flash" },
    }
    await assert.doesNotReject(() => second.beforeHook(spawn))
    assert.notEqual(String(spawn.input.model).toLowerCase(), "tokenlab/deepseek-v4.1-flash")
  })
})

describe("subagent-model-guard known reset cooldowns", () => {
  function makeTempDir(t) {
    const dir = mkdtempSync(join(tmpdir(), "oc-known-reset-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  async function setupGuard(t, options = {}, sessionInfo = { parentID: null, agent: "worker" }) {
    let beforeHook = null
    let retryHook = null
    const switches = []
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: true,
        useSharedState: false,
        routerStatePath: "",
        opencodeCooldownsPath: "",
        latencyStatsPath: "",
        opencodeDbPath: "",
        ...options,
      },
      session: {
        get: async () => sessionInfo,
        hook: async (name, fn) => {
          if (name === "retry") retryHook = fn
          return { dispose() {} }
        },
        switchModel: async ({ sessionID, model }) => {
          switches.push({ sessionID, model })
        },
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
    })
    t.after(() => dispose())
    return { beforeHook, retryHook, switches }
  }

  test("tokenlab 5h hard limit cools until quota free-up, not a blind 1h", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const nowSec = Math.floor(Date.now() / 1000)
    const startMin = Math.floor(nowSec / 60) - 4
    const freeUp = (startMin * 60) + 5 * 3600
    writeFileSync(
      quotaPath,
      JSON.stringify({
        version: 1,
        updated_at: nowSec,
        token_windows: {
          tokenlab: {
            rolling_5h_limit: 2000000,
            daily_limit: 5000000,
            buckets: {
              [String(startMin)]: 700000,
              [String(startMin + 2)]: 700000,
              [String(startMin + 4)]: 636187,
            },
            rolling_5h_reset_at: freeUp,
            defer_until: freeUp,
          },
        },
      }),
    )
    const { retryHook } = await setupGuard(t, {
      quotaStatePath: quotaPath,
      opencodeCooldownsPath: cooldownPath,
      routerStatePath: join(tmpDir, "router-state.json"),
    })
    await retryHook({
      sessionID: "sess_tokenlab_reset",
      agent: "worker",
      model: { providerID: "tokenlab", id: "DeepSeek-V4.1-Flash" },
      error: { status: 429, message: "Tokenlab 5h token limit reached" },
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    })
    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    const until = persisted.provider_cooldowns?.tokenlab?.until
    assert.ok(until >= freeUp - 5, `expected cooldown until ~${freeUp}, got ${until}`)
    assert.ok(until <= freeUp + 120, `tokenlab cooldown must follow the 5h free-up, not UTC midnight; got ${until}`)
    assert.ok(until > nowSec + 4 * 3600, "tokenlab cooldown must outlast a blind 1h retry")
  })

  test("free_daily_busy capacity 429 is transient and self-heals stale block", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const nowMs = Date.now(), nowSec = nowMs / 1000
    const busyMsg =
      '{"error":{"message":"Free requests are at capacity right now. Retry in a few seconds, or activate a plan for priority.","type":"rate_limit_error","code":"free_daily_busy"}}'
    writeFileSync(quotaPath, JSON.stringify({
      version: 1,
      token_windows: { tokenlab: { rolling_5h_limit: 2e6, daily_limit: 5e6, daily_reset_at: nowSec + 26000, blocked_until: nowSec + 26000, blocked_reason: `Rate limit atteint (HTTP 429) sur DeepSeek-V4.1-Flash: ${busyMsg}`.slice(0, 120), buckets: {} } },
    }))
    const pacing = readQuotaPacing(quotaPath, nowMs)
    assert.equal(pacing.tokenWindows.tokenlab?.hardBlock, false)
    assert.equal(knownResetMsForProvider(pacing, "tokenlab", nowMs, `http_429 ${busyMsg}`), 0)
    const { retryHook } = await setupGuard(t, { quotaStatePath: quotaPath, opencodeCooldownsPath: cooldownPath, routerStatePath: join(tmpDir, "router-state.json") })
    await retryHook({ sessionID: "sess_tokenlab_busy", agent: "worker", model: { providerID: "tokenlab", id: "DeepSeek-V4.1-Flash" }, error: { status: 429, message: busyMsg }, attempt: 1, decision: { retry: true, delay: 8000 } })
    let persisted = {}
    try { persisted = JSON.parse(readFileSync(cooldownPath, "utf8")) } catch {}
    assert.equal(persisted.provider_cooldowns?.tokenlab, undefined)
    const modelUntil = persisted.model_cooldowns?.["tokenlab/deepseek-v4.1-flash"]?.until || 0
    assert.ok(modelUntil - nowSec <= 65, `expected short transient cooldown, got ${modelUntil - nowSec}s`)
  })

  test("openrouter daily 429 cools until next UTC midnight", async (t) => {
    const tmpDir = makeTempDir(t)
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const { retryHook } = await setupGuard(t, {
      quotaStatePath: join(tmpDir, "missing-quota.json"),
      opencodeCooldownsPath: cooldownPath,
      routerStatePath: join(tmpDir, "router-state.json"),
    })
    await retryHook({
      sessionID: "sess_or_daily",
      agent: "worker",
      model: "openrouter/google/gemma-4-31b-it:free",
      error: { status: 429, message: "Rate limit exceeded: free-models-per-day daily RPD" },
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    })
    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    const until = persisted.provider_cooldowns?.openrouter?.until
    const now = new Date()
    const midnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1) / 1000
    assert.ok(until >= midnight - 5, `expected daily cooldown until UTC midnight, got ${until}`)
  })

  test("opencode-go quota uses quota-state reset_ts", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const nowSec = Math.floor(Date.now() / 1000)
    const rollingReset = nowSec + 3.5 * 3600
    writeFileSync(
      quotaPath,
      JSON.stringify({
        opencode_go: {
          fetched_at: nowSec,
          mode: "conserve",
          rate_limited: true,
          rolling: { status: "rate-limited", percent: 100, reset_ts: rollingReset },
          weekly: { status: "ok", percent: 20, reset_ts: nowSec + 86400 },
          monthly: { status: "ok", percent: 10, reset_ts: nowSec + 10 * 86400 },
        },
      }),
    )
    const { retryHook } = await setupGuard(
      t,
      {
        quotaStatePath: quotaPath,
        opencodeCooldownsPath: cooldownPath,
        routerStatePath: join(tmpDir, "router-state.json"),
      },
      { parentID: null, agent: "explore" },
    )
    await retryHook({
      sessionID: "sess_go_reset",
      agent: "explore",
      model: { providerID: "opencode-go", id: "deepseek-v4.1-flash" },
      error: { name: "GoUsageLimitError", status: 429, message: "GoUsageLimitError: 5h usage limit reached" },
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    })
    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    const until = persisted.model_cooldowns?.["opencode-go/deepseek-v4.1-flash"]?.until
    assert.ok(until >= rollingReset - 5, `expected Go cooldown until reset_ts ${rollingReset}, got ${until}`)
    assert.ok(until > nowSec + 3600, "Go 5h quota must not collapse to a 1h cooldown")
  })

  test("groq TPM 429 uses short header reset while daily 429 lasts until daily reset", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      quotaPath,
      JSON.stringify({
        headers: {
          groq: {
            reset_tokens_at: nowSec + 40,
            reset_requests_at: nowSec + 40,
            reset_day_at: nowSec + 6 * 3600,
          },
        },
      }),
    )
    const shortGuard = await setupGuard(t, {
      quotaStatePath: quotaPath,
      opencodeCooldownsPath: cooldownPath,
      routerStatePath: join(tmpDir, "router-short.json"),
      allowUnknownRoutes: true,
    })
    await shortGuard.retryHook({
      sessionID: "sess_groq_tpm",
      agent: "worker",
      model: "groq/openai/gpt-oss-120b",
      error: {
        status: 429,
        message: "Rate limit reached for TPM",
        headers: { "retry-after": "40", "x-ratelimit-reset-tokens": "40s" },
      },
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    })
    let persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    const shortUntil = persisted.provider_cooldowns?.groq?.until
    assert.ok(shortUntil <= nowSec + 90, `TPM cooldown should stay short, got ${shortUntil}`)

    const dailyPath = join(tmpDir, "opencode-cooldowns-daily.json")
    const dailyGuard = await setupGuard(t, {
      quotaStatePath: quotaPath,
      opencodeCooldownsPath: dailyPath,
      routerStatePath: join(tmpDir, "router-daily.json"),
      allowUnknownRoutes: true,
    })
    await dailyGuard.retryHook({
      sessionID: "sess_groq_tpd",
      agent: "worker",
      model: "groq/openai/gpt-oss-120b",
      error: { status: 429, message: "Rate limit reached for TPD tokens per day" },
      attempt: 1,
      decision: { retry: true, delay: 8000 },
    })
    persisted = JSON.parse(readFileSync(dailyPath, "utf8"))
    const dailyUntil = persisted.provider_cooldowns?.groq?.until
    assert.ok(dailyUntil >= nowSec + 5 * 3600, `daily Groq cooldown should last until daily reset, got ${dailyUntil}`)
  })

  test("follow-up switches model when the child provider is blocked", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      quotaPath,
      JSON.stringify({
        token_windows: {
          tokenlab: {
            rolling_5h_limit: 2000000,
            daily_limit: 5000000,
            buckets: { [String(Math.floor(nowSec / 60))]: 1980000 },
          },
        },
      }),
    )
    const { beforeHook, switches } = await setupGuard(t, {
      quotaStatePath: quotaPath,
      routerStatePath: join(tmpDir, "router-state.json"),
      opencodeCooldownsPath: join(tmpDir, "opencode-cooldowns.json"),
    })
    const spawn = {
      tool: "subagent",
      sessionID: "parent_follow",
      messageID: "m_follow_spawn",
      input: { agent: "worker", model: "opencode-go/beam-contributor" },
    }
    await beforeHook(spawn)
    const follow = {
      tool: "subagent",
      sessionID: "parent_follow",
      messageID: "m_follow_up",
      input: { agent: "worker", sessionID: "child_follow_1", model: "tokenlab/DeepSeek-V4.1-Flash" },
    }
    await assert.doesNotReject(() => beforeHook(follow))
    assert.notEqual(follow.input.model, "tokenlab/DeepSeek-V4.1-Flash")
    assert.ok(switches.length >= 1, "follow-up must switch the child model instead of throwing")
  })

  test("healthy tokenlab budget_reset_at and routeway reset_day_at do not poison non-budget or 404 cooldowns", async (t) => {
    const tmpDir = makeTempDir(t)
    const quotaPath = join(tmpDir, "quota-state.json")
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const nowMs = Date.now()
    const nowSec = Math.floor(nowMs / 1000)
    const budgetReset = nowSec + 20 * 86400
    const routewayDaily = nowSec + 10 * 3600
    writeFileSync(
      quotaPath,
      JSON.stringify({
        headers: {
          tokenlab: {
            provider: "tokenlab",
            budget_limit_usd: 5.0,
            budget_remaining_usd: 1.5647,
            budget_reset_at: budgetReset,
            limit_requests: 30,
            remaining_requests: 29,
            status_code: 200,
            updated_at: nowSec,
          },
          routeway: {
            provider: "routeway",
            limit_day: 200,
            remaining_day: 193,
            reset_day_at: routewayDaily,
            limit_requests: 5,
            remaining_requests: 1,
            reset_requests_at: nowSec - 10,
            updated_at: nowSec,
          },
        },
      }),
    )
    const pacing = readQuotaPacing(quotaPath, nowMs)
    assert.equal(knownResetMsForProvider(pacing, "tokenlab", nowMs, "hard-quota rate limit exceeded"), 0)
    assert.equal(knownResetMsForProvider(pacing, "tokenlab", nowMs, "http_404 model not found"), 0)
    assert.ok(knownResetMsForProvider(pacing, "tokenlab", nowMs, "http_402 insufficient credits") > 10 * 86400 * 1000)
    assert.equal(knownResetMsForProvider(pacing, "routeway", nowMs, "hard-quota rate limit exceeded"), 0)
    const exhaustedPacing = {
      ...pacing,
      headers: {
        ...pacing.headers,
        tokenlab: { ...pacing.headers.tokenlab, budget_remaining_usd: 0.01 },
      },
    }
    assert.ok(knownResetMsForProvider(exhaustedPacing, "tokenlab", nowMs, "hard-quota") > 10 * 86400 * 1000)

    const { retryHook } = await setupGuard(t, {
      quotaStatePath: quotaPath,
      routerStatePath: join(tmpDir, "router-state.json"),
      opencodeCooldownsPath: cooldownPath,
    })
    await retryHook({
      sessionID: "sess_tokenlab_404",
      agent: "worker",
      model: { providerID: "tokenlab", id: "DeepSeek-V4.1-Flash" },
      error: { status: 404, message: "model not found" },
      attempt: 1,
      decision: { retry: false, delay: 0 },
    })
    const persisted = JSON.parse(readFileSync(cooldownPath, "utf8"))
    const until = persisted.model_cooldowns?.["tokenlab/deepseek-v4.1-flash"]?.until
    assert.ok(
      until > nowSec && until - nowSec <= 22_000,
      `404 cooldown should use 6h MODEL_UNAVAILABLE_COOLDOWN_MS, not 20d budget reset, got ${until - nowSec}s`,
    )
  })
})

describe("subagent-model-guard adaptive routing", () => {
  const pool = [
    "opencode-go/beam-contributor",
    "opencode-go/hy4-flash",
    "opencode/hy4-flash-free",
    "tokenlab/DeepSeek-V4.1-Flash",
    "opencode-go/deepseek-v4.1-flash",
    "opencode-go/qwen3.8-flash",
  ]

  test("normal pace prefers fast Zen, then cheap Go Eco", () => {
    const ranked = rankAdaptiveRoutes(pool, { agent: "worker", mode: "normal" })
    assert.equal(ranked[0], "opencode/hy4-flash-free")
    assert.ok(ranked.indexOf("opencode/hy4-flash-free") < ranked.indexOf("opencode-go/hy4-flash"))
    assert.ok(ranked.indexOf("opencode-go/hy4-flash") < ranked.indexOf("opencode-go/beam-contributor"))
    assert.ok(ranked.indexOf("opencode-go/hy4-flash") < ranked.indexOf("opencode-go/qwen3.8-flash"))
  })

  test("conserve and pace-limited prefer Zen, then off-quota Go", () => {
    const ranked = rankAdaptiveRoutes(pool, { agent: "worker", mode: "conserve", paceLimited: true })
    assert.equal(ranked[0], "opencode/hy4-flash-free")
    assert.ok(ranked.indexOf("opencode/hy4-flash-free") < ranked.indexOf("opencode-go/beam-contributor"))
    assert.ok(ranked.indexOf("opencode-go/beam-contributor") < ranked.indexOf("tokenlab/DeepSeek-V4.1-Flash"))
    assert.ok(ranked.indexOf("tokenlab/DeepSeek-V4.1-Flash") < ranked.indexOf("opencode-go/hy4-flash"))
  })

  test("slow models are temporarily demoted and recover after the cooldown", () => {
    const tracker = new LatencyTracker()
    const now = 1_800_000_000_000
    for (let i = 0; i < 5; i++) tracker.record("opencode-go/hy4-flash", 20_000, 9_000, now + i)
    assert.equal(tracker.isSlowDemoted("opencode-go/hy4-flash", now + 10), true)
    const demoted = rankAdaptiveRoutes(pool, {
      agent: "worker",
      mode: "normal",
      slowDemoted: (key) => tracker.isSlowDemoted(key, now + 10),
    })
    assert.ok(demoted.indexOf("opencode-go/hy4-flash") > demoted.indexOf("opencode-go/beam-contributor"))
    assert.equal(tracker.isSlowDemoted("opencode-go/hy4-flash", now + 46 * 60_000), false)
  })

  test("PRIMARY_ROUTES no longer lists superseded or weak models", () => {
    assert.equal(routes.PRIMARY_ROUTES.includes("opencode/nemotron-3.5-super-vl-free"), false)
    assert.equal(routes.PRIMARY_ROUTES.includes("opencode/subq-savant-1.4-free"), false)
    assert.equal(routes.PRIMARY_ROUTES.includes("tokenlab/DeepSeek-V4-Flash"), false)
    assert.ok(routes.PRIMARY_ROUTES.includes("opencode-go/hy4-flash"))
    assert.ok(routes.MEGA_ROUTES.includes("opencode-go/subq-savant-1.5"))
  })

  test("goActive does not penalize healthy Zen free models, including big-pickle", () => {
    const zenPool = [
      "opencode/big-pickle",
      "opencode/hy4-flash-free",
      "opencode-go/hy4-flash",
      "opencode-go/deepseek-v4.1-flash",
      "opencode-go/beam-contributor",
    ]
    const ranked = rankAdaptiveRoutes(zenPool, { agent: "worker", mode: "normal", goActive: true })
    assert.ok(ranked.indexOf("opencode/hy4-flash-free") < ranked.indexOf("opencode-go/hy4-flash"))
    assert.ok(ranked.indexOf("opencode/big-pickle") < ranked.indexOf("opencode-go/hy4-flash"))
    assert.ok(
      adaptiveRankScore("opencode/big-pickle", { agent: "worker", mode: "normal", goActive: true }) <
        adaptiveRankScore("opencode-go/hy4-flash", { agent: "worker", mode: "normal", goActive: true }),
    )
    assert.equal(
      adaptiveRankScore("opencode/hy4-flash-free", { agent: "worker", mode: "normal", goActive: true }),
      adaptiveRankScore("opencode/hy4-flash-free", { agent: "worker", mode: "normal", goActive: false }),
    )
    const conserve = rankAdaptiveRoutes(zenPool, {
      agent: "worker",
      mode: "conserve",
      paceLimited: true,
      goActive: true,
    })
    assert.ok(conserve.indexOf("opencode/hy4-flash-free") < conserve.indexOf("opencode-go/beam-contributor"))
  })

  test("primary-model diversity penalty is a moderate tie-breaker, not a hard ban", () => {
    assert.ok(PRIMARY_MODEL_DIVERSITY_PENALTY > 0)
    assert.ok(PRIMARY_MODEL_DIVERSITY_PENALTY < 20)
    const ranked = rankAdaptiveRoutes(pool, {
      agent: "worker",
      mode: "normal",
      goActive: true,
      zenBlocked: true,
      primaryModelKey: "opencode-go/deepseek-v4.1-flash",
    })
    assert.notEqual(ranked[0], "opencode-go/deepseek-v4.1-flash")
    assert.ok(ranked.indexOf("opencode-go/hy4-flash") < ranked.indexOf("opencode-go/deepseek-v4.1-flash"))
    const fallback = rankAdaptiveRoutes(["opencode-go/deepseek-v4.1-flash", "opencode-go/qwen3.8-flash"], {
      agent: "worker",
      mode: "normal",
      primaryModelKey: "opencode-go/deepseek-v4.1-flash",
    })
    assert.equal(fallback[0], "opencode-go/deepseek-v4.1-flash")
  })
})

describe("subagent-model-guard silent reroute and worker diversity", () => {
  function makeTempDir(t) {
    const dir = mkdtempSync(join(tmpdir(), "oc-silent-reroute-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  async function setupGuard(t, options = {}, sessionInfo = { parentID: null }) {
    let beforeHook = null
    const dispose = await subagentModelGuard.setup({
      options: {
        enabled: true,
        configPath: TEMPLATE_PATH,
        dynamicRoutes: false,
        dynamicQuota: false,
        useSharedState: false,
        routerStatePath: "",
        opencodeCooldownsPath: "",
        latencyStatsPath: "",
        opencodeDbPath: "",
        ...options,
      },
      session: {
        get: async () => sessionInfo,
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          return { dispose() {} }
        },
      },
    })
    t.after(() => dispose())
    return { beforeHook }
  }

  test("silently reroutes a disallowed, tier-mismatched, or cooling model instead of throwing", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      routerPath,
      JSON.stringify({
        model_cooldowns: {
          "opencode-go/hy4-flash": { until: nowSec + 1800, reason: "http_429_overloaded", streak: 1 },
        },
      }),
    )
    const { beforeHook } = await setupGuard(t, { routerStatePath: routerPath })

    const forbidden = {
      tool: "subagent",
      sessionID: "s_silent_forbidden",
      messageID: "m_silent_forbidden",
      input: { agent: "worker", model: "groq/openai/gpt-oss-120b" },
    }
    await assert.doesNotReject(() => beforeHook(forbidden))
    assert.notEqual(forbidden.input.model, "groq/openai/gpt-oss-120b")
    assert.ok(String(forbidden.input.model).includes("/"))

    const tier = {
      tool: "subagent",
      sessionID: "s_silent_tier",
      messageID: "m_silent_tier",
      input: { agent: "worker", model: "opencode-go/qwen4-max" },
    }
    await assert.doesNotReject(() => beforeHook(tier))
    assert.notEqual(tier.input.model, "opencode-go/qwen4-max")

    const cooling = {
      tool: "subagent",
      sessionID: "s_silent_cool",
      messageID: "m_silent_cool",
      input: { agent: "worker", model: "opencode-go/hy4-flash" },
    }
    await assert.doesNotReject(() => beforeHook(cooling))
    assert.notEqual(cooling.input.model, "opencode-go/hy4-flash")
  })

  test("hard throw remains when no healthy alternative exists or on maxFollowUpsPerChild", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const dynPath = join(tmpDir, "dynamic-routes.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      routerPath,
      JSON.stringify({ provider_cooldowns: { opencode: { until: nowSec + 3600, reason: "http_429_daily" } } }),
    )
    writeFileSync(
      dynPath,
      JSON.stringify({
        version: 1,
        generated_at: nowSec,
        go_off_quota: [],
        go_eco: [],
        go_pro: [],
        free_routes: ["opencode/hy4-flash-free"],
        suggestion_pools: { fast: ["opencode/hy4-flash-free"] },
      }),
    )
    const isolated = await setupGuard(t, {
      dynamicRoutes: true,
      dynamicRoutesPath: dynPath,
      routerStatePath: routerPath,
    })
    await assert.rejects(
      () =>
        isolated.beforeHook({
          tool: "subagent",
          sessionID: "s_no_alt",
          messageID: "m_no_alt",
          input: { agent: "fast", model: "opencode/hy4-flash-free" },
        }),
      /\[subagent-model-guard\].*cooldown/i,
    )

    const { beforeHook } = await setupGuard(t, { maxFollowUpsPerChild: 1 })
    await beforeHook({
      tool: "subagent",
      sessionID: "s_follow_cap",
      messageID: "m_follow_spawn",
      input: { agent: "worker", model: "opencode-go/beam-contributor" },
    })
    await assert.doesNotReject(() =>
      beforeHook({
        tool: "subagent",
        sessionID: "s_follow_cap",
        messageID: "m_follow_1",
        input: { agent: "worker", sessionID: "child_follow_cap", model: "opencode-go/beam-contributor" },
      }),
    )
    await assert.rejects(
      () =>
        beforeHook({
          tool: "subagent",
          sessionID: "s_follow_cap",
          messageID: "m_follow_2",
          input: { agent: "worker", sessionID: "child_follow_cap", model: "opencode-go/beam-contributor" },
        }),
      /Limite de reprises atteinte/,
    )
  })

  test("worker prefers a distinct healthy model over cloning the primary session model", async (t) => {
    const { beforeHook } = await setupGuard(
      t,
      {},
      { parentID: null, model: "opencode-go/deepseek-v4.1-flash#max" },
    )
    const clone = {
      tool: "subagent",
      sessionID: "s_div_clone",
      messageID: "m_div_clone",
      input: { agent: "worker", model: "opencode-go/deepseek-v4.1-flash#max" },
    }
    await assert.doesNotReject(() => beforeHook(clone))
    assert.notEqual(clone.input.model, "opencode-go/deepseek-v4.1-flash")
    assert.ok(
      clone.input.model === "opencode-go/hy4-flash" ||
        clone.input.model === "opencode/hy4-flash-free" ||
        clone.input.model === "opencode/muse-ember-1.1-free" ||
        clone.input.model === "opencode-go/muse-ember-1.1" ||
        clone.input.model === "opencode-go/subq-savant-1.5",
      `worker should pick a distinct healthy free/eco model, got "${clone.input.model}"`,
    )
  })

  test("worker falls back to the primary model when every other healthy candidate is blocked or slow", async (t) => {
    const tmpDir = makeTempDir(t)
    const routerPath = join(tmpDir, "router-state.json")
    const nowSec = Math.floor(Date.now() / 1000)
    const blocked = {}
    for (const route of [
      ...routes.CODING_WORKER_ROUTES,
      ...routes.PRIMARY_ROUTES,
      ...routes.GO_ECO_ROUTES,
      ...routes.ZEN_FREE_ROUTES,
      ...routes.SECONDARY_FREE_ROUTES,
      ...routes.GO_OFF_QUOTA_ROUTES,
    ]) {
      const key = route.toLowerCase()
      if (key === "opencode-go/deepseek-v4.1-flash") continue
      blocked[key] = { until: nowSec + 3600, reason: "test-block", streak: 1 }
    }
    writeFileSync(routerPath, JSON.stringify({ model_cooldowns: blocked }))
    const { beforeHook } = await setupGuard(
      t,
      { routerStatePath: routerPath },
      { parentID: null, model: { providerID: "opencode-go", id: "deepseek-v4.1-flash", variant: "max" } },
    )
    const fallback = {
      tool: "subagent",
      sessionID: "s_div_fallback",
      messageID: "m_div_fallback",
      input: { agent: "worker", model: "opencode-go/deepseek-v4.1-flash" },
    }
    await assert.doesNotReject(() => beforeHook(fallback))
    assert.equal(fallback.input.model, "opencode-go/deepseek-v4.1-flash")
  })
})

// ---------------------------------------------------------------------------
// desktop-notify behavioral tests
// ---------------------------------------------------------------------------
describe("desktop-notify behavioral", () => {
  function makeEventQueue(events) {
    const q = [...events]
    let waiter = null
    return {
      push(e) {
        if (waiter) {
          const resolve = waiter
          waiter = null
          resolve({ value: e, done: false })
        } else {
          q.push(e)
        }
      },
      [Symbol.asyncIterator]() {
        return {
          next() {
            if (q.length > 0) return Promise.resolve({ value: q.shift(), done: false })
            return new Promise((resolve) => {
              waiter = resolve
            })
          },
        }
      },
    }
  }

  test("malformed events do not stop subsequent valid session.idle processing", async (t) => {
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dn-"))
    t.after(() => rmSync(tmpDir, { recursive: true, force: true }))
    const fakeBin = join(tmpDir, "bin")
    mkdirSync(fakeBin)
    const notifyLog = join(tmpDir, "notify.log")
    const fakeNotify = join(fakeBin, "notify-send")
    writeFileSync(fakeNotify, `#!/bin/sh\necho "$@" >> "${notifyLog}"\nexit 0\n`, "utf8")
    chmodSync(fakeNotify, 0o755)
    const origPath = process.env.PATH
    process.env.PATH = `${fakeBin}:${origPath ?? ""}`
    t.after(() => { process.env.PATH = origPath })

    const getCallIds = []
    const q = makeEventQueue([])
    const ctx = {
      location: { directory: tmpDir },
      session: {
        async get({ sessionID }) {
          getCallIds.push(sessionID)
          return { data: { parentID: null, title: "My Session" } }
        },
      },
      event: {
        subscribe() {
          return q
        },
      },
    }
    const dispose = desktopNotify.setup(ctx)
    t.after(() => dispose())

    // malformed events
    const malformedGetter = {}
    Object.defineProperty(malformedGetter, "data", { get() { throw new Error("boom data") } })
    q.push(null)
    q.push(malformedGetter)
    q.push({ type: "session.idle" }) // missing data
    q.push({ type: "session.idle", data: { sessionID: "" } }) // empty sessionID
    // valid event
    q.push({ type: "session.idle", data: { sessionID: "sess_valid" } })

    await waitUntil(() => getCallIds.includes("sess_valid"), 2000)
    assert.ok(getCallIds.includes("sess_valid"), "valid session.idle should be processed")
  })

  test("once() LRU caps at 200 entries so evicted first sessionID is not suppressed", async (t) => {
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dn2-"))
    t.after(() => rmSync(tmpDir, { recursive: true, force: true }))
    const fakeBin = join(tmpDir, "bin")
    mkdirSync(fakeBin)
    const notifyLog = join(tmpDir, "notify.log")
    const fakeNotify = join(fakeBin, "notify-send")
    writeFileSync(fakeNotify, `#!/bin/sh\necho "$@" >> "${notifyLog}"\nexit 0\n`, "utf8")
    chmodSync(fakeNotify, 0o755)
    const origPath = process.env.PATH
    process.env.PATH = `${fakeBin}:${origPath ?? ""}`
    t.after(() => { process.env.PATH = origPath })

    const q = makeEventQueue([])
    const ctx = {
      location: { directory: tmpDir },
      session: {
        async get({ sessionID }) {
          return { data: { parentID: null, title: sessionID } }
        },
      },
      event: {
        subscribe() {
          return q
        },
      },
    }
    const dispose = desktopNotify.setup(ctx)
    t.after(() => dispose())

    // emit 205 unique session.idle events
    for (let i = 0; i < 205; i++) {
      q.push({ type: "session.idle", data: { sessionID: `s_${i}` } })
    }
    await waitUntil(() => {
      try {
        const c = readFileSync(notifyLog, "utf8").trim().split("\n").filter(Boolean).length
        return c >= 205
      } catch {
        return false
      }
    }, 5000)

    // re-emit first; should NOT be suppressed (evicted)
    const before = readFileSync(notifyLog, "utf8").trim().split("\n").filter(Boolean).length
    q.push({ type: "session.idle", data: { sessionID: "s_0" } })
    await waitUntil(() => {
      try {
        const c = readFileSync(notifyLog, "utf8").trim().split("\n").filter(Boolean).length
        return c > before
      } catch {
        return false
      }
    }, 2000)
    const after = readFileSync(notifyLog, "utf8").trim().split("\n").filter(Boolean).length
    assert.ok(after > before, "evicted first sessionID should trigger a new notification")
  })

  test("ignores T3 Code background helper sessions across all notification events", async (t) => {
    const tmpDir = mkdtempSync(join(tmpdir(), "oc-dn3-"))
    t.after(() => rmSync(tmpDir, { recursive: true, force: true }))
    const fakeBin = join(tmpDir, "bin")
    mkdirSync(fakeBin)
    const notifyLog = join(tmpDir, "notify.log")
    const fakeNotify = join(fakeBin, "notify-send")
    writeFileSync(fakeNotify, `#!/bin/sh\necho "$@" >> "${notifyLog}"\nexit 0\n`, "utf8")
    chmodSync(fakeNotify, 0o755)
    const origPath = process.env.PATH
    process.env.PATH = `${fakeBin}:${origPath ?? ""}`
    t.after(() => { process.env.PATH = origPath })

    const titles = {
      s_t3: "T3 Code generateThreadTitle",
      s_user: "Ma discussion normale",
    }
    const q = makeEventQueue([])
    const ctx = {
      location: { directory: tmpDir },
      session: {
        async get({ sessionID }) {
          return { data: { parentID: null, title: titles[sessionID] ?? sessionID } }
        },
      },
      event: {
        subscribe() {
          return q
        },
      },
    }
    const dispose = desktopNotify.setup(ctx)
    t.after(() => dispose())

    q.push({ type: "permission.asked", data: { id: "req_t3", sessionID: "s_t3", action: "shell", resources: ["rtk git status"] } })
    q.push({ type: "session.idle", data: { sessionID: "s_t3" } })
    q.push({ type: "session.execution.failed", data: { sessionID: "s_t3", error: { message: "boom" } } })
    q.push({ type: "permission.asked", data: { id: "req_user", sessionID: "s_user", action: "shell", resources: ["ls"] } })

    await waitUntil(() => {
      try {
        return readFileSync(notifyLog, "utf8").includes("Ma discussion normale")
      } catch {
        return false
      }
    }, 2000)

    const log = readFileSync(notifyLog, "utf8")
    assert.ok(!log.includes("T3 Code generateThreadTitle"), `T3 Code helper should be silent, got:\n${log}`)
    assert.ok(log.includes("Ma discussion normale"), "normal session should still notify")
  })
})

// ---------------------------------------------------------------------------
// refusal-fallback malformed event stream test
// ---------------------------------------------------------------------------
describe("refusal-fallback event stream resilience", () => {
  test("malformed event in subscribe stream does not stop session.deleted cleanup", async (t) => {
    const { sharedState } = await import("../opencode-plugins/refusal-fallback/runtime.mjs")
    const state = sharedState()
    state.pending.set("sess_del", { originalModel: { providerID: "opencode", id: "m" }, createdAt: Date.now() })

    const q = []
    let waiter = null
    const pushEvent = (e) => {
      if (waiter) {
        const resolve = waiter
        waiter = null
        resolve({ value: e, done: false })
      } else {
        q.push(e)
      }
    }
    const iterable = {
      [Symbol.asyncIterator]() {
        return {
          next() {
            if (q.length > 0) return Promise.resolve({ value: q.shift(), done: false })
            return new Promise((resolve) => {
              waiter = resolve
            })
          },
        }
      },
    }
    const ctx = {
      options: { enabled: true, chain: [] },
      session: {
        hook() { return { dispose() {} } },
        async get() { return { model: { providerID: "opencode", id: "m" } } },
        async context() { return { data: [] } },
        async switchModel() {},
        async synthetic() {},
      },
      event: {
        subscribe() { return iterable },
      },
    }
    const dispose = refusalFallback.setup(ctx)
    t.after(() => dispose())

    const malformed = {}
    Object.defineProperty(malformed, "data", { get() { throw new Error("boom data") } })
    pushEvent(malformed)
    pushEvent({ type: "session.deleted", data: { sessionID: "sess_del" } })

    await waitUntil(() => !state.pending.has("sess_del"), 2000)
    assert.equal(state.pending.has("sess_del"), false, "session.deleted should clean pending")
  })
})

// ---------------------------------------------------------------------------
// subagent-model-guard missing-callID rollback + cache invalidation + poolAgents
// ---------------------------------------------------------------------------
describe("subagent-model-guard extra behavioral", () => {
  test("afterTool error without callID rolls back unbound active entry", async (t) => {
    let beforeHook = null
    let afterHook = null
    const dispose = await subagentModelGuard.setup({
      options: { enabled: true, configPath: TEMPLATE_PATH, dynamicRoutes: false, dynamicQuota: false, useSharedState: false },
      session: {
        get: async () => ({ parentID: null }),
        hook: async () => ({ dispose() {} }),
      },
      tool: {
        hook: async (name, fn) => {
          if (name === "execute.before") beforeHook = fn
          if (name === "execute.after") afterHook = fn
          return { dispose() {} }
        },
      },
    })
    t.after(() => dispose())

    const first = {
      tool: "subagent",
      sessionID: "sess_rb",
      messageID: "m_rb1",
      input: { agent: "worker", model: "opencode-go/beam-contributor" },
    }
    await assert.doesNotReject(() => beforeHook(first))

    // failed spawn with no callID
    afterHook({ tool: "subagent", sessionID: "sess_rb", status: "error", input: { agent: "worker", model: "opencode-go/beam-contributor" } })

    const second = {
      tool: "subagent",
      sessionID: "sess_rb",
      messageID: "m_rb2",
      input: { agent: "worker", model: "opencode-go/beam-contributor" },
    }
    await assert.doesNotReject(() => beforeHook(second))
  })

  test("quota.ts cache invalidates on same mtimeMs but different size/content", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "oc-quota-cache-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const nowSec = Math.floor(Date.now() / 1000)
    const p = join(dir, "quota.json")
    const mtime = new Date(nowSec * 1000)
    writeFileSync(p, JSON.stringify({ opencode_go: { mode: "burn", fetched_at: nowSec - 10 } }))
    utimesSync(p, mtime, mtime)
    const first = readQuotaPacing(p, nowSec * 1000)
    assert.equal(first.mode, "burn")

    // rewrite with different content/size but same mtime
    writeFileSync(p, JSON.stringify({ opencode_go: { mode: "conserve", fetched_at: nowSec - 10, pace_limited: true } }))
    utimesSync(p, mtime, mtime)
    const second = readQuotaPacing(p, nowSec * 1000)
    assert.equal(second.mode, "conserve")
  })

  test("dynamic-routes.ts cache invalidates on same mtimeMs but different size/content", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "oc-dyn-cache-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const nowSec = Math.floor(Date.now() / 1000)
    const p = join(dir, "dynamic-routes.json")
    const mtime = new Date(nowSec * 1000)
    const v1 = {
      version: 1,
      generated_at: nowSec,
      free_routes: ["tokenlab/deepseek-v4.1-flash"],
      go_off_quota: [],
      go_eco: [],
      go_pro: [],
      suggestion_pools: { worker: ["tokenlab/deepseek-v4.1-flash"] },
    }
    writeFileSync(p, JSON.stringify(v1))
    utimesSync(p, mtime, mtime)
    const first = readDynamicRoutes(p, nowSec * 1000)
    assert.deepEqual(first.suggestionPools.worker, ["tokenlab/deepseek-v4.1-flash"])

    const v2 = {
      version: 1,
      generated_at: nowSec,
      free_routes: ["opencode-go/beam-contributor"],
      go_off_quota: [],
      go_eco: [],
      go_pro: [],
      suggestion_pools: { worker: ["opencode-go/beam-contributor"] },
      note: "padding-to-change-size",
    }
    writeFileSync(p, JSON.stringify(v2))
    utimesSync(p, mtime, mtime)
    const second = readDynamicRoutes(p, nowSec * 1000)
    assert.deepEqual(second.suggestionPools.worker, ["opencode-go/beam-contributor"])
  })

  test("dynamic-routes ignores invalid poolAgents keys, keeps valid", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "oc-dyn-poolkeys-"))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const nowSec = Math.floor(Date.now() / 1000)
    const p = join(dir, "dynamic-routes.json")
    writeFileSync(
      p,
      JSON.stringify({
        version: 1,
        generated_at: nowSec,
        free_routes: ["tokenlab/deepseek-v4.1-flash", "opencode-go/beam-contributor"],
        go_off_quota: [],
        go_eco: [],
        go_pro: [],
        suggestion_pools: {
          __proto__: ["tokenlab/deepseek-v4.1-flash"],
          "Bad Key!": ["tokenlab/deepseek-v4.1-flash"],
          worker: ["opencode-go/beam-contributor"],
        },
      }),
    )
    const overlay = readDynamicRoutes(p, nowSec * 1000)
    assert.deepEqual(overlay.suggestionPools.worker, ["opencode-go/beam-contributor"])
    assert.equal(Object.prototype.hasOwnProperty.call(overlay.suggestionPools, "__proto__"), false)
  })

  test("delegation-guard treats T3 Code delegate_task as delegation and orchestrator_capabilities as exempt", async () => {
    const hooks = {}
    const cleanup = delegationGuard.setup({
      options: { maxStateful: 2, maxRecon: 3, maxTotal: 4 },
      client: { session: { get: async () => ({ data: { id: "ses_t3_cross", parentID: null } }) } },
      on(eventName, fn) {
        hooks[eventName] = fn
      },
    })
    try {
      const sid = "ses_t3_cross"
      // Exempt T3 orchestration reads must not burn stateful/recon counters
      await hooks["tool.execute.before"]({ sessionID: sid, tool: "mcp_t3-code_orchestrator_capabilities", input: {} })
      await hooks["tool.execute.before"]({ sessionID: sid, tool: "t3-code_task_status", input: {} })
      // Use 2 stateful calls (at cap)
      await hooks["tool.execute.before"]({ sessionID: sid, tool: "edit", input: {} })
      await hooks["tool.execute.before"]({ sessionID: sid, tool: "edit", input: {} })
      // Cross-provider delegate_task must still be allowed and reset counters on success
      await hooks["tool.execute.before"]({ sessionID: sid, tool: "mcp_t3-code_delegate_task", input: {} })
      hooks["tool.execute.after"]({ sessionID: sid, tool: "mcp_t3-code_delegate_task", status: "ok", input: {} })
      // After reset, another stateful call succeeds
      await hooks["tool.execute.before"]({ sessionID: sid, tool: "edit", input: {} })
    } finally {
      cleanup?.()
    }
  })

  test("delegation-guard Tier-0 read nudge triggers above 200L and throttles to once per 10m per kind", async () => {
    const hooks = {}
    const origNow = Date.now
    let now = origNow()
    Date.now = () => now
    const cleanup = delegationGuard.setup({
      on(eventName, fn) {
        hooks[eventName] = fn
      },
    })
    try {
      const sid = "ses_tier0_throttle"
      const makeLines = (n) => Array.from({ length: n }, (_, i) => `line ${i + 1}`).join("\n")

      // 200L read must NOT trigger the >200L Tier-0 nudge
      const ev200 = { sessionID: sid, tool: "read", input: { filePath: "/tmp/t0-a.txt", limit: 200 }, output: makeLines(200) }
      hooks["tool.execute.after"](ev200)
      assert.doesNotMatch(ev200.output, /Tier 0/)

      // 201L read MUST trigger the >200L Tier-0 nudge
      const ev201 = { sessionID: sid, tool: "read", input: { filePath: "/tmp/t0-b.txt", limit: 201 }, output: makeLines(201) }
      hooks["tool.execute.after"](ev201)
      assert.match(ev201.output, /Tier 0.*>200L/)

      // Second large read within 10 minutes must be throttled
      now += 5 * 60_000
      const ev201Again = { sessionID: sid, tool: "read", input: { filePath: "/tmp/t0-c.txt", limit: 250 }, output: makeLines(250) }
      hooks["tool.execute.after"](ev201Again)
      assert.doesNotMatch(ev201Again.output, /Tier 0/)

      // Distinct-read streak shares the "read" nudge kind and stays throttled within 10 minutes
      const evStreak = { sessionID: sid, tool: "read", input: { filePath: "/tmp/t0-d.txt", limit: 50 }, output: makeLines(50) }
      hooks["tool.execute.after"](evStreak)
      assert.doesNotMatch(evStreak.output, /Tier 0/)

      // After 10 minutes, the nudge may fire again
      now += 6 * 60_000
      const evAfterWindow = { sessionID: sid, tool: "read", input: { filePath: "/tmp/t0-e.txt", limit: 220 }, output: makeLines(220) }
      hooks["tool.execute.after"](evAfterWindow)
      assert.match(evAfterWindow.output, /Tier 0.*>200L/)

      // Independent kind ("large-diff-review") is not blocked by the "read" throttle
      const evDiff1 = { sessionID: sid, tool: "bash", input: { command: "git diff" }, output: makeLines(180) }
      hooks["tool.execute.after"](evDiff1)
      assert.match(evDiff1.output, /Diff >150L/)

      const evDiff2 = { sessionID: sid, tool: "bash", input: { command: "git diff" }, output: makeLines(180) }
      hooks["tool.execute.after"](evDiff2)
      assert.doesNotMatch(evDiff2.output, /Diff >150L/)
    } finally {
      Date.now = origNow
      cleanup?.()
    }
  })
})
