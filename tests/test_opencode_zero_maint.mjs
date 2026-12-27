import assert from "node:assert/strict"
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, beforeEach, describe, test } from "node:test"

import {
  LatencyTracker,
  MAX_TRACKED_MODELS,
  STALE_SAMPLE_AGE_MS,
  adaptiveRankScore,
} from "../opencode/plugins/subagent-model-guard/adaptive-routes.ts"
import { isDailyQuotaText, readQuotaPacing } from "../opencode/plugins/subagent-model-guard/quota.ts"
import refusalFallback from "../opencode/plugins/refusal-fallback/index.ts"
import { sharedState } from "../opencode/plugins/refusal-fallback/runtime.mjs"
import delegationGuard, { detectUnboundedRootScan } from "../opencode/plugins/delegation-guard/index.ts"
import desktopNotify from "../opencode/plugins/desktop-notify/index.ts"
import { clearNoRewriteCacheForTest, runHookOpencode } from "../opencode/plugins/rtk/index.ts"

describe("zero-maint: adaptive-routes.ts", () => {
  test("ingestPersisted uses persistedSamples, deduplicates overlap, and refreshes demotion", () => {
    const now = Date.now()
    const tracker = new LatencyTracker()
    const key = "opencode-go/test-slow"
    const samples = Array.from({ length: 5 }, (_, i) => ({
      turnMs: 25_000,
      ttftMs: 9_000,
      at: now - (5 - i) * 1000,
    }))
    tracker.ingestPersisted({ models: { [key]: { samples } } }, now)
    assert.equal(tracker.samples.size, 0, "persisted samples must not pollute live samples")
    assert.equal(tracker.persistedSamples.get(key)?.length, 5)
    assert.equal(tracker.isSlowDemoted(key, now), true, "slow persisted samples should demote route")

    // Seed identical rows into dbSamples + live samples: dedup should prevent double-counting.
    tracker.dbSamples.set(key, [...samples])
    tracker.samples.set(key, [samples[0]])
    const merged = tracker["allSamples"](key)
    assert.equal(merged.length, 5, "identical (at, turnMs, ttftMs) samples must deduplicate")
  })

  test("pruneStale sweeps >24h entries and enforces MAX_TRACKED_MODELS cap", () => {
    const now = Date.now()
    const staleAt = now - STALE_SAMPLE_AGE_MS - 10_000
    const tracker = new LatencyTracker()

    tracker.samples.set("stale/live", [{ turnMs: 1000, at: staleAt }])
    tracker.persistedSamples.set("stale/persisted", [{ turnMs: 1000, at: staleAt }])
    tracker.demotedUntil.set("stale/demoted", staleAt)
    tracker.reprobeAfter.set("stale/reprobe", staleAt)

    for (let i = 0; i < MAX_TRACKED_MODELS + 25; i++) {
      tracker.record(`prov/model-${i}`, 1000, undefined, now)
    }
    tracker.pruneStale(now)

    assert.equal(tracker.samples.has("stale/live"), false)
    assert.equal(tracker.persistedSamples.has("stale/persisted"), false)
    assert.equal(tracker.demotedUntil.has("stale/demoted"), false)
    assert.equal(tracker.reprobeAfter.has("stale/reprobe"), false)
    assert.ok(tracker.samples.size <= MAX_TRACKED_MODELS)
  })

  test("conserve mode ranks unknown routes worse than metered Go", () => {
    const unknownScore = adaptiveRankScore("unknown/mystery-paid", { mode: "conserve" })
    const meteredGoScore = adaptiveRankScore("opencode-go/glm-5.3", { mode: "conserve" })
    assert.ok(unknownScore >= 10, `expected unknown route score >= 10, got ${unknownScore}`)
    assert.equal(meteredGoScore, 8)
    assert.ok(unknownScore > meteredGoScore)
  })
})

describe("zero-maint: quota.ts", () => {
  let tmpDir

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "opencode-zm-quota-"))
  })

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true })
  })

  test("isDailyQuotaText checks daily patterns before concurrency", () => {
    assert.equal(isDailyQuotaText("at most 5 requests per day"), true)
    assert.equal(isDailyQuotaText("at most 2 concurrent requests"), false)
    assert.equal(isDailyQuotaText("free_daily_busy: try again in a few seconds"), false)
  })

  test("readQuotaPacing scales token floor proportionally and normalizes defer_until ms/s", () => {
    const nowSec = Math.floor(Date.now() / 1000)
    const deferSec = nowSec + 1800
    const pathOk = join(tmpDir, "quota-ok.json")
    writeFileSync(
      pathOk,
      JSON.stringify({
        updated_at: nowSec,
        token_windows: {
          smallprov: {
            rolling_5h_limit: 40_000,
            rolling_5h_used: 0,
            defer_until: deferSec * 1000,
          },
          nearfull: {
            rolling_5h_limit: 40_000,
            rolling_5h_used: 39_500,
            defer_until: deferSec,
          },
        },
      }),
    )

    const pacing = readQuotaPacing(pathOk, nowSec * 1000)
    assert.equal(pacing.tokenWindows.smallprov.mode, "normal")
    assert.equal(pacing.tokenWindows.smallprov.hardBlock, false)
    assert.equal(pacing.tokenWindows.nearfull.hardBlock, true)
    assert.ok(pacing.tokenWindows.nearfull.deferUntil >= nowSec + 300)
    // Verify ms defer_until also normalized to epoch seconds on a blocked entry
    const pathMs = join(tmpDir, "quota-ms.json")
    writeFileSync(
      pathMs,
      JSON.stringify({
        updated_at: nowSec,
        token_windows: {
          msprov: {
            rolling_5h_limit: 40_000,
            rolling_5h_used: 0,
            blocked_until: deferSec,
            defer_until: (deferSec + 60) * 1000,
          },
        },
      }),
    )
    const pacingMs = readQuotaPacing(pathMs, nowSec * 1000)
    assert.equal(pacingMs.tokenWindows.msprov.hardBlock, true)
    assert.ok(
      Math.abs(pacingMs.tokenWindows.msprov.deferUntil - (deferSec + 60)) <= 1,
      `expected ms deferUntil normalized to ~${deferSec + 60}, got ${pacingMs.tokenWindows.msprov.deferUntil}`,
    )
  })
})

describe("zero-maint: refusal-fallback/index.ts", () => {
  let tmpDir

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "opencode-zm-rf-"))
    const state = sharedState()
    state.pending.clear()
    state.busy.clear()
    state.processed.clear()
  })

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true })
  })

  test("teardown disposes experimental.idle hook handle and error never leaks busy", async () => {
    let idleHandler
    let disposed = false
    let getCalls = 0
    const ctx = {
      options: { chain: ["alt/model"] },
      session: {
        hook(name, fn) {
          if (name === "experimental.idle") idleHandler = fn
          return () => {
            disposed = true
          }
        },
        async get() {
          getCalls += 1
          if (getCalls === 1) throw new Error("boom")
          return { data: { model: { providerID: "p", id: "m" } } }
        },
        async context() {
          return { data: [] }
        },
      },
    }
    const dispose = refusalFallback.setup(ctx)
    assert.equal(typeof idleHandler, "function")
    await idleHandler({ sessionID: "sess_err" })
    assert.equal(sharedState().busy.has("sess_err"), false, "busy must be cleared even after error")
    await idleHandler({ sessionID: "sess_err" })
    assert.equal(getCalls, 2, "subsequent idle event must not be stuck behind leaked busy flag")
    dispose()
    assert.equal(disposed, true, "experimental.idle dispose handle must be invoked on teardown")
  })

  test("Case A does not markProcessed when all eligible candidates were cooled and failed", async () => {
    const cooldownPath = join(tmpDir, "opencode-cooldowns.json")
    const nowSec = Math.floor(Date.now() / 1000)
    writeFileSync(
      cooldownPath,
      JSON.stringify({
        provider_cooldowns: {},
        model_cooldowns: { "alt/cooled-model": { until: nowSec + 3600, reason: "429" } },
      }),
    )
    let idleHandler
    let attempt = 0
    const ctx = {
      options: {
        chain: ["alt/cooled-model"],
        routerStatePath: join(tmpDir, "missing.json"),
        opencodeCooldownsPath: cooldownPath,
      },
      session: {
        hook(name, fn) {
          if (name === "experimental.idle") idleHandler = fn
          return () => {}
        },
        async get() {
          return { data: { model: { providerID: "orig", id: "m" } } }
        },
        async context() {
          return {
            data: [
              {
                id: "msg_refused_cooled",
                type: "assistant",
                finish: "content-filter",
                content: [{ type: "text", text: "I can't help with that." }],
              },
            ],
          }
        },
        async switchModel() {
          attempt += 1
          if (attempt === 1) throw new Error("still rate-limited")
        },
        async synthetic() {
          return { id: "syn_1" }
        },
      },
    }
    const dispose = refusalFallback.setup(ctx)
    try {
      await idleHandler({ sessionID: "sess_cool" })
      assert.equal(attempt, 1)
      // Cooldown clears; retry on same message ID must run because it was NOT permanently marked processed.
      writeFileSync(cooldownPath, JSON.stringify({ provider_cooldowns: {}, model_cooldowns: {} }))
      await idleHandler({ sessionID: "sess_cool" })
      assert.equal(attempt, 2, "cooled-out failure must remain retryable once cooldown expires")
    } finally {
      dispose()
    }
  })
})

describe("zero-maint: delegation-guard/index.ts", () => {
  test("detectUnboundedRootScan catches normalized find root paths", () => {
    assert.notEqual(detectUnboundedRootScan("find // -name foo"), null)
    assert.notEqual(detectUnboundedRootScan("find /./ -name foo"), null)
    assert.notEqual(detectUnboundedRootScan("find /etc/.. -name foo"), null)
    assert.equal(detectUnboundedRootScan("find /etc -name foo"), null)
  })

  test("concurrent isPrimarySession lookups coalesce into a single RPC", async () => {
    let beforeHook
    let getCalls = 0
    const ctx = {
      tool: {
        hook(name, fn) {
          if (name === "execute.before") beforeHook = fn
          return () => {}
        },
      },
      session: {
        hook() {
          return () => {}
        },
        async get() {
          getCalls += 1
          await new Promise((r) => setTimeout(r, 30))
          return { data: { parentID: "parent_1" } }
        },
      },
    }
    const dispose = delegationGuard.setup(ctx, { maxStateful: 2, maxRecon: 3, maxTotal: 4 })
    try {
      await Promise.all([
        beforeHook({ tool: "read", sessionID: "s_coal", input: { filePath: "a.ts" } }),
        beforeHook({ tool: "read", sessionID: "s_coal", input: { filePath: "b.ts" } }),
        beforeHook({ tool: "read", sessionID: "s_coal", input: { filePath: "c.ts" } }),
      ])
      assert.equal(getCalls, 1, `expected 1 coalesced session.get call, got ${getCalls}`)
    } finally {
      if (typeof dispose === "function") dispose()
    }
  })
})

describe("zero-maint: desktop-notify/index.ts", () => {
  test("hung ctx.session.get times out without stalling subsequent events", async () => {
    let calls = 0
    let secondSeen
    const secondPromise = new Promise((resolve) => {
      secondSeen = resolve
    })
    const ctx = {
      location: { directory: "/tmp/proj" },
      session: {
        get({ sessionID }) {
          calls += 1
          if (sessionID === "hung") return new Promise(() => {})
          secondSeen(sessionID)
          return Promise.resolve({ data: { parentID: "sub" } })
        },
      },
      event: {
        async *subscribe() {
          yield { type: "session.idle", data: { sessionID: "hung" } }
          yield { type: "session.idle", data: { sessionID: "ok" } }
        },
      },
    }
    const start = Date.now()
    const dispose = desktopNotify.setup(ctx)
    try {
      const seen = await secondPromise
      const elapsed = Date.now() - start
      assert.equal(seen, "ok")
      assert.equal(calls, 2)
      assert.ok(elapsed < 4500, `expected timeout < 4.5s, took ${elapsed}ms`)
    } finally {
      dispose()
    }
  })
})

describe("zero-maint: rtk/index.ts", () => {
  let tmpDir

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "opencode-zm-rtk-"))
    clearNoRewriteCacheForTest()
  })

  afterEach(() => {
    clearNoRewriteCacheForTest()
    rmSync(tmpDir, { recursive: true, force: true })
  })

  test("runHookOpencode caches clean no-rewrite responses and returns rewritten commands", async () => {
    const countFile = join(tmpDir, "count.txt")
    const stubBin = join(tmpDir, "fake-rtk.sh")
    writeFileSync(
      stubBin,
      `#!/bin/sh
echo x >> "${countFile}"
cmd="$*"
case "$cmd" in
  *"git status"*) echo '{"command":"rtk git status"}' ;;
  *) echo '{}' ;;
esac
`,
    )
    chmodSync(stubBin, 0o755)

    assert.equal(await runHookOpencode(stubBin, "echo hello"), null)
    assert.equal(await runHookOpencode(stubBin, "echo hello"), null)
    assert.equal(readFileSync(countFile, "utf8").trim().split("\n").length, 1, "no-rewrite should hit LRU cache")

    clearNoRewriteCacheForTest()
    assert.equal(await runHookOpencode(stubBin, "echo hello"), null)
    assert.equal(readFileSync(countFile, "utf8").trim().split("\n").length, 2, "cache clear forces re-exec")

    assert.equal(await runHookOpencode(stubBin, "git status"), "rtk git status")
  })
})
