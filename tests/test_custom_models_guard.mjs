import { test, describe, afterEach } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

import subagentModelGuard from "../opencode-plugins/subagent-model-guard/index.ts"
import { adaptiveRankScore } from "../opencode-plugins/subagent-model-guard/adaptive-routes.ts"

function makeTempEnv(opencodeObj) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smg-custom-"))
  const configPath = path.join(dir, "opencode.json")
  fs.writeFileSync(configPath, JSON.stringify(opencodeObj, null, 2), "utf8")
  const paths = {
    quotaStatePath: path.join(dir, "quota.json"),
    routerStatePath: path.join(dir, "router.json"),
    dynamicRoutesPath: path.join(dir, "dynamic.json"),
    latencyStatsPath: path.join(dir, "latency.json"),
  }
  return { dir, configPath, paths, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) }
}

async function setupGuard(env, extraOptions = {}, sessionObj = { parentID: null }) {
  let beforeHook
  const dispose = await subagentModelGuard.setup({
    options: {
      enabled: true,
      allowUnknownRoutes: false,
      configPath: env.configPath,
      dynamicRoutes: false,
      dynamicQuota: false,
      useSharedState: false,
      ...env.paths,
      ...extraOptions,
    },
    session: {
      get: async () => sessionObj,
      hook: async () => ({ dispose() {} }),
    },
    tool: {
      hook: async (name, fn) => {
        if (name === "execute.before") beforeHook = fn
        return { dispose() {} }
      },
    },
  })
  let seq = 0
  return {
    dispose,
    async spawn(agent, model) {
      seq += 1
      const input = model !== undefined ? { agent, model } : { agent }
      const event = {
        tool: "subagent",
        sessionID: `sess_${seq}`,
        messageID: `msg_${seq}`,
        id: `call_${seq}`,
        input,
      }
      await beforeHook(event)
      return event
    },
  }
}

describe("subagent-model-guard user-configured custom models", () => {
  let env
  let guard
  afterEach(() => {
    guard?.dispose?.()
    guard = undefined
    env?.cleanup?.()
    env = undefined
  })

  test("allows custom provider models from opencode.json without allowUnknownRoutes", async () => {
    env = makeTempEnv({
      provider: {
        ollama: { options: { baseURL: "http://localhost:11434/v1" }, models: { "qwen3:32b": {} } },
        anthropic: {
          options: { baseURL: "https://api.anthropic.com/v1", apiKey: "sk-ant-real" },
          models: { "claude-opus-4-6": {} },
        },
        "my-vllm": { options: { baseURL: "http://127.0.0.1:8000/v1" }, models: { "coder-32b": {} } },
      },
    })
    guard = await setupGuard(env)
    let ev = await guard.spawn("worker", "ollama/qwen3:32b")
    assert.equal(ev.input.model, "ollama/qwen3:32b")
    ev = await guard.spawn("architect", "anthropic/claude-opus-4-6")
    assert.equal(ev.input.model, "anthropic/claude-opus-4-6")
    ev = await guard.spawn("worker", "my-vllm/coder-32b")
    assert.equal(ev.input.model, "my-vllm/coder-32b")
  })

  test("allows explicit agents[role].model for non-managed provider even without provider block", async () => {
    env = makeTempEnv({ agents: { architect: { model: "anthropic/claude-opus-4-6" } } })
    guard = await setupGuard(env)
    const ev = await guard.spawn("architect")
    assert.ok(ev.input.model === undefined || ev.input.model === "anthropic/claude-opus-4-6")
  })

  test("does not swap explicitly requested custom model on primary-model-diversity", async () => {
    env = makeTempEnv({
      provider: {
        anthropic: {
          options: { baseURL: "https://api.anthropic.com/v1", apiKey: "sk-ant-real" },
          models: { "claude-opus-4-6": {} },
        },
      },
    })
    guard = await setupGuard(env, {}, { parentID: null, model: "anthropic/claude-opus-4-6" })
    const ev = await guard.spawn("architect", "anthropic/claude-opus-4-6")
    assert.equal(ev.input.model, "anthropic/claude-opus-4-6")
  })

  test("rejects or reroutes placeholder-key remote custom provider and deprecated custom models", async () => {
    env = makeTempEnv({
      provider: {
        openai: {
          options: { baseURL: "https://api.openai.com/v1", apiKey: "__YOUR_OPENAI_API_KEY__" },
          models: { "gpt-5": {} },
        },
        ollama: {
          options: { baseURL: "http://localhost:11434/v1" },
          models: { "old-model": { status: "deprecated" } },
        },
      },
    })
    guard = await setupGuard(env)
    let ev = await guard.spawn("worker", "openai/gpt-5")
    assert.notEqual(ev.input.model, "openai/gpt-5")
    ev = await guard.spawn("worker", "ollama/old-model")
    assert.notEqual(ev.input.model, "ollama/old-model")
  })

  test("still blocks/reroutes forbidden providers, unlisted managed routes, and unconfigured hallucinated routes", async () => {
    env = makeTempEnv({
      provider: {
        groq: { models: { "llama-test": {} } },
        infron: { models: { "paid-secret": {}, "retired-model:free": {} } },
        tokenlab: { models: { "paid-model": {} } },
        openrouter: { models: { "expensive/unlisted": {} } },
      },
    })
    guard = await setupGuard(env)
    for (const model of [
      "groq/llama-test",
      "infron/paid-secret",
      "tokenlab/paid-model",
      "openrouter/expensive/unlisted",
      "infron/retired-model:free",
      "ghost-provider/fake-model",
    ]) {
      const ev = await guard.spawn("worker", model)
      assert.notEqual(ev.input.model, model, `route ${model} must not be allowed as-is`)
    }
  })

  test("respects allowCustomConfiguredRoutes: false opt-out", async () => {
    env = makeTempEnv({
      provider: {
        ollama: { options: { baseURL: "http://localhost:11434/v1" }, models: { "qwen3:32b": {} } },
      },
    })
    guard = await setupGuard(env, { allowCustomConfiguredRoutes: false })
    const ev = await guard.spawn("worker", "ollama/qwen3:32b")
    assert.notEqual(ev.input.model, "ollama/qwen3:32b")
  })

  test("invalidates opencode.json configCache when file content changes with same mtimeMs", async () => {
    env = makeTempEnv({
      provider: {
        ollama: { options: { baseURL: "http://localhost:11434/v1" }, models: {} },
      },
    })
    guard = await setupGuard(env)
    let ev = await guard.spawn("worker", "ollama/qwen3:32b")
    assert.notEqual(ev.input.model, "ollama/qwen3:32b")
    const stat = fs.statSync(env.configPath)
    fs.writeFileSync(
      env.configPath,
      JSON.stringify(
        { provider: { ollama: { options: { baseURL: "http://localhost:11434/v1" }, models: { "qwen3:32b": {} } } } },
        null,
        2,
      ),
      "utf8",
    )
    fs.utimesSync(env.configPath, stat.atime, stat.mtime)
    ev = await guard.spawn("worker", "ollama/qwen3:32b")
    assert.equal(ev.input.model, "ollama/qwen3:32b")
  })

  test("blocks explicitly priced non-local custom provider models from silent worker custom-route bypass", async () => {
    env = makeTempEnv({
      provider: {
        "paid-proxy": {
          options: { baseURL: "https://api.paid-proxy.example/v1", apiKey: "sk-real-proxy-key" },
          models: {
            "expensive-coder": { cost: { input: 3.0, output: 15.0 } },
            "free-coder": { cost: { input: 0, output: 0 } },
          },
        },
      },
    })
    guard = await setupGuard(env)
    const evPaid = await guard.spawn("worker", "paid-proxy/expensive-coder")
    assert.notEqual(evPaid.input.model, "paid-proxy/expensive-coder")
    const evFree = await guard.spawn("worker", "paid-proxy/free-coder")
    assert.equal(evFree.input.model, "paid-proxy/free-coder")
  })

  test("adaptiveRankScore ranks local ollama/lmstudio models ahead of metered Go in normal and conserve modes", () => {
    for (const localRoute of ["ollama/qwen3:32b", "lmstudio/devstral"]) {
      assert.equal(adaptiveRankScore(localRoute, { agent: "worker", mode: "normal" }), 1)
      assert.ok(
        adaptiveRankScore(localRoute, { agent: "worker", mode: "normal" }) <
          adaptiveRankScore("opencode-go/hy4-flash", { agent: "worker", mode: "normal" }),
      )
      assert.equal(adaptiveRankScore(localRoute, { agent: "worker", mode: "conserve", paceLimited: true }), 1)
      assert.ok(
        adaptiveRankScore(localRoute, { agent: "worker", mode: "conserve", paceLimited: true }) <
          adaptiveRankScore("opencode-go/hy4-flash", { agent: "worker", mode: "conserve", paceLimited: true }),
      )
    }
  })
})
