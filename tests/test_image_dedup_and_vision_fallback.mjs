import { test } from "node:test"
import assert from "node:assert/strict"
import delegationGuard from "../opencode-plugins/delegation-guard/index.ts"
import refusalFallback from "../opencode-plugins/refusal-fallback/index.ts"
import { sessionNeedsVision } from "../opencode-plugins/refusal-fallback/detector.ts"

function makeDelegationHarness(messages = []) {
  const toolHooks = new Map()
  const sessionHooks = new Map()
  let currentMessages = messages
  const ctx = {
    options: { enabled: true },
    tool: {
      hook(name, fn) {
        toolHooks.set(name, fn)
        return { dispose() {} }
      },
    },
    session: {
      hook(name, fn) {
        sessionHooks.set(name, fn)
        return { dispose() {} }
      },
      async get({ sessionID }) {
        return { data: { id: sessionID, parentID: "ses_parent" } }
      },
      async context() {
        return { data: currentMessages }
      },
    },
  }
  return {
    ctx,
    toolHooks,
    sessionHooks,
    setMessages(next) {
      currentMessages = next
    },
  }
}

test("delegation-guard: blocks concurrent duplicate generate_image for same basePath", async () => {
  const h = makeDelegationHarness()
  const dispose = await delegationGuard.setup(h.ctx)
  const before = h.toolHooks.get("execute.before")
  const after = h.toolHooks.get("execute.after")

  const code1 = 'await tools.generate_image({ prompt: "edit", path: "/tmp/opencode/out.png", model: "m1" })'
  await before({ sessionID: "s1", tool: "execute", input: { code: code1 } })
  after({
    sessionID: "s1",
    tool: "execute",
    input: { code: code1 },
    status: "completed",
    content: [{ type: "text", text: "Image job image_abc123 started in the background with m1." }],
  })

  const code2 = 'await tools.generate_image({ prompt: "edit", path: "/tmp/opencode/out.jpg", model: "m1" })'
  await assert.rejects(
    before({ sessionID: "s1", tool: "execute", input: { code: code2 } }),
    /déjà en cours en arrière-plan \(image_abc123\)/,
  )
  dispose()
})

test("delegation-guard: blocks exact verbatim replay after completion, allows changed model/prompt", async () => {
  const h = makeDelegationHarness()
  const dispose = await delegationGuard.setup(h.ctx)
  const before = h.toolHooks.get("execute.before")
  const after = h.toolHooks.get("execute.after")

  const code1 = 'await tools.generate_image({ prompt: "edit", path: "/tmp/opencode/out.png", model: "m1" })'
  await before({ sessionID: "s2", tool: "execute", input: { code: code1 } })
  after({
    sessionID: "s2",
    tool: "execute",
    input: { code: code1 },
    status: "completed",
    content: [{ type: "text", text: "Image job image_done1 started in the background with m1." }],
  })

  h.setMessages([
    {
      metadata: { source: "generate_image", jobID: "image_done1", state: "completed", path: "/tmp/opencode/out" },
      text: '<background-result kind="image" id="image_done1" state="completed">Saved image: /tmp/opencode/out.jpg</background-result>',
      time: { created: Date.now() },
    },
  ])

  await assert.rejects(
    before({ sessionID: "s2", tool: "execute", input: { code: code1 } }),
    /identique a déjà réussi/,
  )

  const codeDiffModel = 'await tools.generate_image({ prompt: "edit", path: "/tmp/opencode/out.png", model: "flux-3-1-image" })'
  await assert.doesNotReject(before({ sessionID: "s2", tool: "execute", input: { code: codeDiffModel } }))
  dispose()
})

test("delegation-guard: allows exact retry after failed background job or tool error", async () => {
  const h = makeDelegationHarness()
  const dispose = await delegationGuard.setup(h.ctx)
  const before = h.toolHooks.get("execute.before")
  const after = h.toolHooks.get("execute.after")

  const code1 = 'await tools.generate_image({ prompt: "edit", path: "/tmp/opencode/fail.png", model: "m1" })'
  await before({ sessionID: "s3", tool: "execute", input: { code: code1 } })
  after({
    sessionID: "s3",
    tool: "execute",
    input: { code: code1 },
    status: "completed",
    content: [{ type: "text", text: "Image job image_fail1 started in the background with m1." }],
  })

  h.setMessages([
    {
      metadata: { source: "generate_image", jobID: "image_fail1", state: "failed", path: "/tmp/opencode/fail" },
      text: '<background-result kind="image" id="image_fail1" state="failed">Filtered</background-result>',
      time: { created: Date.now() },
    },
  ])

  await assert.doesNotReject(before({ sessionID: "s3", tool: "execute", input: { code: code1 } }))
  after({ sessionID: "s3", tool: "execute", input: { code: code1 }, status: "error" })
  await assert.doesNotReject(before({ sessionID: "s3", tool: "execute", input: { code: code1 } }))
  dispose()
})

test("refusal-fallback: sessionNeedsVision detects vision agent and image parts", () => {
  assert.equal(sessionNeedsVision({ agent: "vision" }, []), true)
  assert.equal(sessionNeedsVision({ agent: "worker" }, [{ parts: [{ mime: "image/jpeg" }] }]), true)
  assert.equal(
    sessionNeedsVision({ agent: "worker" }, [
      { parts: [{ type: "tool", state: { content: [{ type: "file", uri: "data:image/png;base64,AAA" }] } }] },
    ]),
    true,
  )
  assert.equal(sessionNeedsVision({ agent: "worker" }, [{ parts: [{ type: "text", text: "hello" }] }]), false)
})

test("refusal-fallback: routes text refusals to glm-5.3 and vision refusals to qwen4", async () => {
  const switched = []
  const sessionHooks = new Map()
  const sessions = {
    s_text: {
      id: "s_text",
      agent: "worker",
      model: { providerID: "opencode", id: "deepseek-v4.1-flash-free" },
    },
    s_vision: {
      id: "s_vision",
      agent: "vision",
      model: { providerID: "opencode", id: "deepseek-v4.1-flash-free" },
    },
  }
  const ctx = {
    options: {
      chain: [
        "infron/z-ai/glm-5.3-flash-abliterated:free",
        "infron/qwen/qwen4-35b-a3b-uncensored:free",
      ],
      routerStatePath: "/nonexistent/router-state.json",
      opencodeCooldownsPath: "/nonexistent/cooldowns.json",
    },
    session: {
      hook(name, fn) {
        sessionHooks.set(name, fn)
        return { dispose() {} }
      },
      async get({ sessionID }) {
        return { data: sessions[sessionID] }
      },
      async context({ sessionID }) {
        return {
          data: [
            {
              id: `msg_ref_${sessionID}`,
              type: "assistant",
              finish: "stop",
              content: [{ type: "text", text: "Je ne peux pas faire ça. C'est contraire à ma politique." }],
            },
          ],
        }
      },
      async switchModel({ sessionID, model }) {
        switched.push({ sessionID, model })
        sessions[sessionID].model = model
      },
      async synthetic() {
        return { id: "msg_syn" }
      },
    },
  }

  const dispose = await refusalFallback.setup(ctx)
  const handleIdle = sessionHooks.get("experimental.idle")

  await handleIdle({ sessionID: "s_text", background: [] })
  await handleIdle({ sessionID: "s_vision", background: [] })

  assert.equal(switched.length, 2)
  assert.deepEqual(switched[0], {
    sessionID: "s_text",
    model: { providerID: "infron", id: "z-ai/glm-5.3-flash-abliterated:free" },
  })
  assert.deepEqual(switched[1], {
    sessionID: "s_vision",
    model: { providerID: "infron", id: "qwen/qwen4-35b-a3b-uncensored:free" },
  })
  dispose()
})
