import { test, after, before } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

import * as ruleGuard from "../antigravity/hooks/rule-guard.mjs"
import { sanitizeEditLineNumberPrefixes, isReadOnlyShellCommand } from "../opencode/plugins/delegation-guard/index.ts"

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "upstream-root-causes-"))
after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

let convCounter = 0
function convId() {
  return `u-${++convCounter}-${Date.now()}`
}
function makeFile(lines = 200) {
  const p = path.join(tmpDir, `f${convCounter}-${Date.now()}.txt`)
  fs.writeFileSync(p, Array.from({ length: lines }, (_, i) => `line ${i + 1}`).join("\n") + "\n", "utf8")
  return p
}

function writeTranscript(entries) {
  const p = path.join(tmpDir, `t-${convCounter}-${Date.now()}.jsonl`)
  fs.writeFileSync(p, entries.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8")
  return p
}

test("rule-guard: /compact resets stale high-context tokens so read_file is not choked to 80L", () => {
  const cid = convId()
  const transcriptPath = writeTranscript([
    { type: "PLANNER_RESPONSE", input_tokens: 180000, cache_read_tokens: 40000 },
  ])
  ruleGuard.handlePreInvocationGuard({ conversationId: cid, transcriptPath, lastUserInput: "hello" })
  const f1 = makeFile(250)
  ruleGuard.handleMcpToolTracker({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: "call_mcp_tool",
      args: { ServerName: "free-router", ToolName: "free_write_draft", Arguments: JSON.stringify({ output_path: f1, instruction: "draft something long enough here" }) },
    },
  })
  const r1 = ruleGuard.handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: "read_file", args: { Path: f1, StartLine: 1, EndLine: 130 } } })
  assert.equal(r1.decision, "deny")
  // compact
  ruleGuard.handlePreInvocationGuard({ conversationId: cid, transcriptPath, lastUserInput: "/compact continue work" })
  const r2 = ruleGuard.handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: "read_file", args: { Path: f1, StartLine: 1, EndLine: 130 } } })
  assert.equal(r2.decision, "allow")
})

test("rule-guard: readLatestContextInfo detects <CONTEXT_SUMMARY> in USER_INPUT as compacted, and reads newer PLANNER_RESPONSE after it", () => {
  const transcriptPath = writeTranscript([
    { type: "PLANNER_RESPONSE", input_tokens: 200000, cache_read_tokens: 10000 },
    { type: "USER_INPUT", content: "<CONTEXT_SUMMARY>summary here</CONTEXT_SUMMARY>" },
  ])
  const info1 = ruleGuard.readLatestContextInfo(transcriptPath)
  assert.equal(info1.tokens, 0)
  assert.equal(info1.compacted, true)
  fs.appendFileSync(transcriptPath, JSON.stringify({ type: "PLANNER_RESPONSE", input_tokens: 4000, cache_read_tokens: 12000 }) + "\n")
  const info2 = ruleGuard.readLatestContextInfo(transcriptPath)
  assert.equal(info2.tokens, 16000)
  assert.equal(info2.compacted, false)
})

test("rule-guard: handleReadGuard normalizes inverted StartLine > EndLine via overwrite", () => {
  const cid = convId()
  const f = makeFile(200)
  const res = ruleGuard.handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: "read_file", args: { Path: f, StartLine: 150, EndLine: 20 } } })
  assert.equal(res.decision, "allow")
  assert.equal(res.overwrite?.EndLine, 169)
  assert.match(String(res.additionalContext || res.systemMessage || ""), /StartLine\/EndLine/)
})

test("rule-guard: handleReadGuard emits proactive heads-up on 1st unanalyzed >120L file and exempts step outputs from consecutive-read streak", () => {
  const cid = convId()
  const f = makeFile(160)
  const r = ruleGuard.handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: "read_file", args: { Path: f, StartLine: 1, EndLine: 60 } } })
  assert.equal(r.decision, "allow")
  assert.match(String(r.additionalContext || r.systemMessage || ""), /Heads-up:/)
  // step outputs
  for (let i = 1; i <= 4; i++) {
    const stepPath = path.join(tmpDir, ".system_generated", "steps", String(i), "output.txt")
    fs.mkdirSync(path.dirname(stepPath), { recursive: true })
    fs.writeFileSync(stepPath, Array.from({ length: 150 }, (_, k) => `l${k}`).join("\n") + "\n", "utf8")
    const rr = ruleGuard.handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: "read_file", args: { Path: stepPath, StartLine: 1, EndLine: 60 } } })
    assert.equal(rr.decision, "allow")
  }
})

test("delegation-guard: sanitizeEditLineNumberPrefixes strips read line-number prefixes safely", () => {
  const filePath = path.join(tmpDir, "rust.txt")
  fs.writeFileSync(filePath, "    Hud, TargetHud, Zoom,\n}\n", "utf8")
  const eventA = { input: { filePath, oldString: "    Hud, TargetHud, Zoom,\n31: }", newString: "    Hud, TargetHud, Zoom, XRay,\n31: }" } }
  const retA = sanitizeEditLineNumberPrefixes(eventA, filePath)
  assert.equal(retA, true)
  assert.equal(eventA.input.oldString, "    Hud, TargetHud, Zoom,\n}")
  assert.equal(eventA.input.newString, "    Hud, TargetHud, Zoom, XRay,\n}")

  const filePathB = path.join(tmpDir, "literal.txt")
  fs.writeFileSync(filePathB, "10: literal entry\n11: keep\n", "utf8")
  const eventB = { input: { filePath: filePathB, oldString: "10: literal entry\n11: keep", newString: "10: literal entry\n11: keep" } }
  const retB = sanitizeEditLineNumberPrefixes(eventB, filePathB)
  assert.equal(retB, false)
  assert.equal(eventB.input.oldString, "10: literal entry\n11: keep")

  // Case C ambiguous
  const filePathC = path.join(tmpDir, "dup.txt")
  fs.writeFileSync(filePathC, "foo\nbar\nfoo\nbar\n", "utf8")
  const eventC = { input: { filePath: filePathC, oldString: "1: foo\n2: bar", newString: "1: foo\n2: bar", replaceAll: false } }
  const retC = sanitizeEditLineNumberPrefixes(eventC)
  assert.equal(retC, false)
  assert.equal(eventC.input.oldString, "1: foo\n2: bar")
})

test("delegation-guard: isReadOnlyShellCommand classifies safe find/adb/systemctl recon as read-only and keeps mutating commands stateful", () => {
  const truthy = [
    "find ~/projects -maxdepth 2 -name '*.ts'",
    "ls -la /tmp && find /tmp -maxdepth 1",
    "which adb; adb devices -l",
    "adb -s ABC123 shell getprop ro.product.model",
    "adb -s ABC123 shell pm list packages",
    "systemctl --user status ai-config-sync.timer",
    "systemctl list-timers --all",
    "jq '.version' package.json",
  ]
  for (const c of truthy) assert.equal(isReadOnlyShellCommand(c), true, c)
  const falsy = [
    "find /tmp/x -delete",
    "find /tmp/x -exec rm -f {} +",
    "adb -s ABC123 shell rm -rf /tmp/x",
    "adb install app.apk",
    "adb reboot",
    "systemctl --user restart ai-config-sync.service",
    "find /tmp > /tmp/out.txt",
    'adb shell "getprop foo && rm /tmp/x"',
  ]
  for (const c of falsy) assert.equal(isReadOnlyShellCommand(c), false, c)
})
