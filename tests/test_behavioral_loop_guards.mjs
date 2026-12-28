import { test, after, before } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

import { createLoopGuard } from "../opencode/plugins/delegation-guard/loop-guard.ts"
import delegationGuard from "../opencode/plugins/delegation-guard/index.ts"
import subagentModelGuard from "../opencode/plugins/subagent-model-guard/index.ts"
import * as ruleGuard from "../antigravity/hooks/rule-guard.mjs"

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "behavioral-loop-guards-"))
after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

const SYM = Symbol.for("opencode.primary-session-cache.v1")

function cleanSharedCache() {
  const g = globalThis
  if (g[SYM] instanceof Map) g[SYM].clear()
}

before(() => cleanSharedCache())
after(() => cleanSharedCache())

let convCounter = 0
function convId() {
  return `b-${++convCounter}-${Date.now()}`
}
function makeFile(lines = 200) {
  const p = path.join(tmpDir, `f${convCounter}-${Date.now()}.txt`)
  fs.writeFileSync(p, Array.from({ length: lines }, (_, i) => `line ${i + 1}`).join("\n") + "\n", "utf8")
  return p
}

// ---------- Suite 1: loop-guard ----------
test("loop-guard Rule A: 3x identical tool calls blocked on 3rd", () => {
  const lg = createLoopGuard({})
  const ev = { sessionID: "sA", tool: "bash", input: { command: "echo hi" } }
  lg.beforeTool(ev)
  lg.afterTool({ sessionID: "sA", tool: "bash", input: { command: "echo hi" }, status: "completed" })
  lg.beforeTool(ev)
  lg.afterTool({ sessionID: "sA", tool: "bash", input: { command: "echo hi" }, status: "completed" })
  assert.throws(() => lg.beforeTool(ev), /\[loop-guard\]/)
})

test("loop-guard Rule A: changing args resets streak", () => {
  const lg = createLoopGuard({})
  const e1 = { sessionID: "sA2", tool: "bash", input: { command: "echo hi" } }
  const e2 = { sessionID: "sA2", tool: "bash", input: { command: "echo bye" } }
  for (let i = 0; i < 2; i++) {
    lg.beforeTool(e1)
    lg.afterTool({ ...e1, status: "completed" })
  }
  lg.beforeTool(e2)
  lg.afterTool({ ...e2, status: "completed" })
  lg.beforeTool(e1)
  assert.doesNotThrow(() => lg.beforeTool(e1))
})

test("loop-guard Rule A: onPrompt resets streak", () => {
  const lg = createLoopGuard({})
  const ev = { sessionID: "sA3", tool: "bash", input: { command: "echo hi" } }
  for (let i = 0; i < 2; i++) {
    lg.beforeTool(ev)
    lg.afterTool({ ...ev, status: "completed" })
  }
  lg.onPrompt("sA3")
  for (let i = 0; i < 3; i++) {
    if (i < 2) {
      lg.beforeTool(ev)
      lg.afterTool({ ...ev, status: "completed" })
    } else {
      assert.throws(() => lg.beforeTool(ev), /\[loop-guard\]/)
    }
  }
})

test("loop-guard Rule A: exempt tools not blocked", () => {
  const lg = createLoopGuard({})
  for (const t of ["subagent", "task", "question", "wait_agent", "wait", "sleep", "generate_image"]) {
    const ev = { sessionID: `sEx-${t}`, tool: t, input: { x: 1 } }
    for (let i = 0; i < 5; i++) {
      assert.doesNotThrow(() => lg.beforeTool(ev))
      lg.afterTool({ ...ev, status: "completed" })
    }
  }
})

test("loop-guard Rule B: 3x duplicate read blocked on 3rd", () => {
  const lg = createLoopGuard({})
  const p = "/tmp/x.txt"
  const ev = { sessionID: "sB", tool: "read", input: { path: p, offset: 0, limit: 10 } }
  lg.beforeTool(ev)
  lg.afterTool({ ...ev, status: "completed" })
  lg.beforeTool(ev)
  lg.afterTool({ ...ev, status: "completed" })
  assert.throws(() => lg.beforeTool(ev), /Lecture redondante/)
})

test("loop-guard Rule B: edit clears duplicate-read counter", () => {
  const lg = createLoopGuard({})
  const p = "/tmp/y.txt"
  const readEv = { sessionID: "sB2", tool: "read", input: { path: p, offset: 0, limit: 10 } }
  lg.beforeTool(readEv)
  lg.afterTool({ ...readEv, status: "completed" })
  lg.beforeTool(readEv)
  lg.afterTool({ ...readEv, status: "completed" })
  const editEv = { sessionID: "sB2", tool: "edit", input: { path: p, oldString: "a", newString: "b" } }
  lg.beforeTool(editEv)
  lg.afterTool({ ...editEv, status: "completed" })
  assert.doesNotThrow(() => lg.beforeTool(readEv))
})

test("loop-guard Rule C: 2 failed edits block 3rd edit", () => {
  const lg = createLoopGuard({})
  const p = "/tmp/z.txt"
  const ev = { sessionID: "sC", tool: "edit", input: { path: p, oldString: "a", newString: "b" } }
  lg.beforeTool(ev)
  lg.afterTool({ ...ev, status: "error", error: "oldstring not found" })
  lg.beforeTool(ev)
  lg.afterTool({ ...ev, status: "error", error: "oldstring not found" })
  assert.throws(() => lg.beforeTool(ev), /Boucle d'édition/)
})

test("loop-guard Rule C: successful read resets edit failures", () => {
  const lg = createLoopGuard({})
  const p = "/tmp/w.txt"
  const editEv = { sessionID: "sC2", tool: "edit", input: { path: p, oldString: "a", newString: "b" } }
  lg.beforeTool(editEv)
  lg.afterTool({ ...editEv, status: "error", error: "oldstring not found" })
  lg.beforeTool(editEv)
  lg.afterTool({ ...editEv, status: "error", error: "oldstring not found" })
  const readEv = { sessionID: "sC2", tool: "read", input: { path: p } }
  lg.beforeTool(readEv)
  lg.afterTool({ ...readEv, status: "completed" })
  assert.doesNotThrow(() => lg.beforeTool(editEv))
})

test("loop-guard Rule D: 4 consecutive errors trip circuit breaker", () => {
  const lg = createLoopGuard({})
  const sid = "sD"
  for (let i = 0; i < 4; i++) {
    const ev = { sessionID: sid, tool: "bash", input: { command: `cmd${i}` } }
    lg.beforeTool(ev)
    lg.afterTool({ ...ev, status: "error", error: `err${i}` })
  }
  const next = { sessionID: sid, tool: "bash", input: { command: "next" } }
  assert.throws(() => lg.beforeTool(next), /Arrêt de boucle d'erreurs/)
})

test("loop-guard Rule D: 3 identical errors trip circuit breaker", () => {
  const lg = createLoopGuard({})
  const sid = "sD2"
  for (let i = 0; i < 3; i++) {
    const ev = { sessionID: sid, tool: "bash", input: { command: `cmd_${i}` } }
    lg.beforeTool(ev)
    lg.afterTool({ ...ev, status: "error", error: "same error" })
  }
  const next = { sessionID: sid, tool: "bash", input: { command: "y" } }
  assert.throws(() => lg.beforeTool(next), /Arrêt de boucle d'erreurs/)
})

test("loop-guard Rule D: question allowed as recovery", () => {
  const lg = createLoopGuard({})
  const sid = "sD3"
  for (let i = 0; i < 4; i++) {
    const ev = { sessionID: sid, tool: "bash", input: { command: `c${i}` } }
    lg.beforeTool(ev)
    lg.afterTool({ ...ev, status: "error", error: `e${i}` })
  }
  const q = { sessionID: sid, tool: "question", input: { q: "help" } }
  assert.doesNotThrow(() => lg.beforeTool(q))
})

test("loop-guard Rule D: fresh read recovers and resets error streak", () => {
  const lg = createLoopGuard({})
  const sid = "sD4"
  for (let i = 0; i < 3; i++) {
    const ev = { sessionID: sid, tool: "bash", input: { command: `c${i}` } }
    lg.beforeTool(ev)
    lg.afterTool({ ...ev, status: "error", error: `e${i}` })
  }
  const readEv = { sessionID: sid, tool: "read", input: { path: "/tmp/new.txt" } }
  assert.doesNotThrow(() => lg.beforeTool(readEv))
  lg.afterTool({ ...readEv, status: "completed" })
  const next = { sessionID: sid, tool: "bash", input: { command: "after" } }
  assert.doesNotThrow(() => lg.beforeTool(next))
})

// ---------- Suite 2: delegation-guard & subagent-model-guard integration ----------
test("shared primary cache: delegation resolves, subagent hits cache (1 session.get)", async () => {
  cleanSharedCache()
  let delegationCalls = 0
  const ctx = {
    options: { enabled: true, maxStateful: 100, maxRecon: 100, maxTotal: 100 },
    tool: { hook(n, fn) { (ctx._th = ctx._th || new Map()).set(n, fn); return { dispose() {} } } },
    session: {
      hook(n, fn) { (ctx._sh = ctx._sh || new Map()).set(n, fn); return { dispose() {} } },
      async get({ sessionID }) { delegationCalls++; return { data: { id: sessionID, parentID: "" } } },
    },
  }
  const dispose = await delegationGuard.setup(ctx)
  const before = ctx._th.get("execute.before")
  await before({ sessionID: "prim1", tool: "read", input: { path: "/x" } })
  // subagent-model-guard uses shared cache
  const ctx2 = {
    options: { enabled: true, sharedState: false, sessionLookupTimeoutMs: 100 },
    tool: { hook(n, fn) { (ctx2._th = ctx2._th || new Map()).set(n, fn); return { dispose() {} } } },
    session: {
      hook(n, fn) { (ctx2._sh = ctx2._sh || new Map()).set(n, fn); return { dispose() {} } },
      async get({ sessionID }) { throw new Error('rpc timeout') },
    },
    location: { directory: "/tmp" },
  }
  // Force shared cache usage by not providing location? Actually useSharedState requires location.directory.
  // subagent-model-guard checks shared cache first regardless.
  const dispose2 = await subagentModelGuard.setup(ctx2)
  // trigger isPrimarySession via beforeTool on subagent tool
  const before2 = ctx2._th.get("execute.before")
  await assert.doesNotReject(before2({ sessionID: "prim1", tool: "subagent", input: { agent: "worker", model: "opencode-go/beam-contributor" } }))
  assert.equal(delegationCalls, 1, `session.get called ${delegationCalls} times`)
  dispose()
  dispose2()
})

test("delegation deadlock breaker marks session non-primary on nested spawn refusal", async () => {
  cleanSharedCache()
  const ctx = {
    options: { enabled: true, maxStateful: 100, maxRecon: 100, maxTotal: 100 },
    tool: { hook(n, fn) { (ctx._th = ctx._th || new Map()).set(n, fn); return { dispose() {} } } },
    session: {
      hook(n, fn) { (ctx._sh = ctx._sh || new Map()).set(n, fn); return { dispose() {} } },
      async get({ sessionID }) { return { data: { id: sessionID, parentID: undefined } } },
    },
  }
  const dispose = await delegationGuard.setup(ctx)
  const before = ctx._th.get("execute.before")
  const after = ctx._th.get("execute.after")
  await before({ sessionID: "prim2", tool: "read", input: { path: "/x" } })
  // simulate subagent call failing with nested spawn refused
  after({
    sessionID: "prim2",
    tool: "subagent",
    status: "error",
    error: "Spawn imbriqué refusé: nested",
  })
  // subsequent direct tool should be allowed (not deadlock)
  await assert.doesNotReject(before({ sessionID: "prim2", tool: "bash", input: { command: "echo ok" } }))
  dispose()
})

test("subagent-model-guard session lookup timeout + 1 retry", async () => {
  // (a) first hangs, second resolves quickly as primary -> spawn succeeds
  {
    let call = 0
    const ctx = {
      options: { enabled: true, sessionLookupTimeoutMs: 25, sharedState: false },
      tool: { hook(n, fn) { (ctx._th = ctx._th || new Map()).set(n, fn); return { dispose() {} } } },
      session: {
        hook(n, fn) { (ctx._sh = ctx._sh || new Map()).set(n, fn); return { dispose() {} } },
        async get({ sessionID }) {
          call++
          if (call === 1) await new Promise((r) => setTimeout(r, 100))
          return { data: { id: sessionID, parentID: "" } }
        },
      },
    }
    process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS = "25"
    try {
      const dispose = await subagentModelGuard.setup(ctx)
      const before = ctx._th.get("execute.before")
      await assert.doesNotReject(before({ sessionID: "t1", tool: "subagent", input: { agent: "worker", model: "opencode-go/beam-contributor" } }))
      dispose()
    } finally {
      delete process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS
    }
  }
  // (b) both hang -> fails closed, rejects nested spawn
  {
    const ctx = {
      options: { enabled: true, sessionLookupTimeoutMs: 25, sharedState: false },
      tool: { hook(n, fn) { (ctx._th = ctx._th || new Map()).set(n, fn); return { dispose() {} } } },
      session: {
        hook(n, fn) { (ctx._sh = ctx._sh || new Map()).set(n, fn); return { dispose() {} } },
        async get() { await new Promise((r) => setTimeout(r, 100)); return { data: { id: "x", parentID: "" } } },
      },
    }
    process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS = "25"
    try {
      const dispose = await subagentModelGuard.setup(ctx)
      const before = ctx._th.get("execute.before")
      await assert.rejects(before({ sessionID: "t2", tool: "subagent", input: { agent: "worker", model: "opencode-go/beam-contributor" } }), /Spawn imbriqué refusé/i)
      dispose()
    } finally {
      delete process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS
    }
  }
})

// ---------- Suite 3: rule-guard.mjs ----------
test("extractCommandFailure detects snake/camel/output/payload.error", () => {
  assert.equal(ruleGuard.extractCommandFailure({ toolResponse: { exit_code: 2 } }), true)
  assert.equal(ruleGuard.extractCommandFailure({ exitCode: 2 }), true)
  assert.equal(ruleGuard.extractCommandFailure({ result: { output: "Command exited with code 2" } }), true)
  assert.equal(ruleGuard.extractCommandFailure({ error: "boom" }), true)
})

test("extractCommandFailure ignores benign exit code 1 for grep/rg/diff", () => {
  assert.equal(ruleGuard.extractCommandFailure({ exit_code: 1 }, "grep foo"), false)
  assert.equal(ruleGuard.extractCommandFailure({ exit_code: 1 }, "rg foo"), false)
  assert.equal(ruleGuard.extractCommandFailure({ exit_code: 1 }, "diff a b"), false)
})

test("3-strike consecCmdFailure denies next run_command", () => {
  const cid = convId()
  const cwd = tmpDir
  for (let i = 0; i < 3; i++) {
    ruleGuard.handlePostToolUse({
      conversationId: cid,
      cwd,
      toolCall: { name: "run_command", args: { CommandLine: `failing-cmd-${i}` } },
      toolResponse: { exitCode: 2 },
    })
  }
  const r = ruleGuard.handleRunCommandGuard({ conversationId: cid, cwd, toolCall: { name: "run_command", args: { CommandLine: "next-cmd" } } })
  assert.equal(r.decision, "deny")
  // successful command resets
  ruleGuard.handlePostToolUse({
    conversationId: cid,
    cwd,
    toolCall: { name: "run_command", args: { CommandLine: "ok-cmd" } },
    toolResponse: { exitCode: 0 },
  })
  const r2 = ruleGuard.handleRunCommandGuard({ conversationId: cid, cwd, toolCall: { name: "run_command", args: { CommandLine: "after" } } })
  assert.notEqual(r2.decision, "deny")
})

test("2-strike editFailures blind-edit guard", () => {
  const cid = convId()
  const cwd = tmpDir
  const f = makeFile(10)
  for (let i = 0; i < 2; i++) {
    ruleGuard.handlePostToolUse({
      conversationId: cid,
      cwd,
      toolCall: { name: "edit_file", args: { Path: f } },
      error: "old string not found",
    })
  }
  const r = ruleGuard.handleEditGuard({ conversationId: cid, cwd, toolCall: { name: "edit_file", args: { Path: f, Target: "a", Replacement: "b" } } })
  assert.equal(r.decision, "deny")
  // reading clears
  ruleGuard.handleReadGuard({ conversationId: cid, cwd, toolCall: { name: "read_file", args: { Path: f } } })
  const r2 = ruleGuard.handleEditGuard({ conversationId: cid, cwd, toolCall: { name: "edit_file", args: { Path: f, Target: "a", Replacement: "b" } } })
  assert.notEqual(r2.decision, "deny")
})

test("fileEditBursts warning after >=8 edits", () => {
  const cid = convId()
  const cwd = tmpDir
  const f = makeFile(10)
  for (let i = 0; i < 8; i++) {
    ruleGuard.handlePostToolUse({
      conversationId: cid,
      cwd,
      toolCall: { name: "edit_file", args: { Path: f } },
    })
  }
  const r = ruleGuard.handleEditGuard({ conversationId: cid, cwd, toolCall: { name: "edit_file", args: { Path: f, Target: "l0", Replacement: "l1" } } })
  const ctx = r.additionalContext || r.systemMessage || ""
  assert.match(String(ctx), /Edit-thrash|edited/i)
})

test("draftedFiles read credit allows reading large file", () => {
  const cid = convId()
  const cwd = tmpDir
  const f = makeFile(190)
  const r0 = ruleGuard.handleReadGuard({ conversationId: convId(), cwd, toolCall: { name: "read_file", args: { Path: f, StartLine: 1, EndLine: 150 } } })
  assert.equal(r0.decision, "deny")
  ruleGuard.handleMcpToolTracker({
    conversationId: cid,
    cwd,
    toolCall: {
      name: "call_mcp_tool",
      args: {
        ServerName: "free-router",
        ToolName: "free_write_draft",
        Arguments: JSON.stringify({ output_path: f, instruction: "draft something long enough here" }),
      },
    },
  })
  const r = ruleGuard.handleReadGuard({ conversationId: cid, cwd, toolCall: { name: "read_file", args: { Path: f, StartLine: 1, EndLine: 150 } } })
  assert.equal(r.decision, "allow")
})

test("STEP_OUTPUT_PATH_RE excludes multi-read blocks", () => {
  const cid = convId()
  const cwd = tmpDir
  const stepPath1 = path.join(tmpDir, ".system_generated", "steps", "1", "output.txt")
  const stepPath2 = path.join(tmpDir, ".system_generated", "steps", "2", "output.txt")
  fs.mkdirSync(path.dirname(stepPath1), { recursive: true })
  fs.mkdirSync(path.dirname(stepPath2), { recursive: true })
  fs.writeFileSync(stepPath1, Array.from({ length: 150 }, (_, i) => `l${i}`).join("\n") + "\n", "utf8")
  fs.writeFileSync(stepPath2, Array.from({ length: 150 }, (_, i) => `l${i}`).join("\n") + "\n", "utf8")
  const r1 = ruleGuard.handleReadGuard({ conversationId: cid, cwd, toolCall: { name: "read_file", args: { Path: stepPath1, StartLine: 1, EndLine: 100 } } })
  const r2 = ruleGuard.handleReadGuard({ conversationId: cid, cwd, toolCall: { name: "read_file", args: { Path: stepPath2, StartLine: 1, EndLine: 100 } } })
  assert.equal(r1.decision, "allow")
  assert.equal(r2.decision, "allow")
})
