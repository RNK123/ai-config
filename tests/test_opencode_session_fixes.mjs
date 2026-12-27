import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import delegationGuard, {
  detectUnboundedRootScan,
  detectOpenCodeSecretScrape,
  isOpenCodeSessionControl,
  isReadOnlyShellCommand,
} from "../opencode/plugins/delegation-guard/index.ts";

import subagentModelGuard from "../opencode/plugins/subagent-model-guard/index.ts";

function makeCtx(sessionGet) {
  const toolHooks = {};
  const sessionHooks = {};
  const ctx = {
    options: {},
    session: {
      get: sessionGet,
      hook: (name, fn) => {
        sessionHooks[name] = fn;
        return Promise.resolve({ dispose: () => {} });
      },
      switchModel: async () => {},
    },
    tool: {
      hook: (name, fn) => {
        toolHooks[name] = fn;
        return Promise.resolve({ dispose: () => {} });
      },
    },
  };
  return { ctx, toolHooks, sessionHooks };
}

function makeShellEvent(sessionID, command) {
  return { tool: "shell", sessionID, input: { command }, args: { command } };
}

test("detectUnboundedRootScan blocks unbounded root scans", () => {
  const blocked = [
    'grep -rl "linux-cachyos" / 2>/dev/null | grep -v /proc | head -40',
    'find / -name "*ses_d483*"',
    'find / -path "*opencode*" -maxdepth 6 -type d',
    'rg "linux-cachyos" /',
  ];
  for (const cmd of blocked) {
    assert.notEqual(detectUnboundedRootScan(cmd), null, cmd);
  }
  const allowed = [
    'grep -rl "linux-cachyos" /etc /boot',
    "find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -name 'limine.conf' -print",
    "find / -xdev -name limine.conf",
    "find / -maxdepth 1 -ls",
    "grep -rl --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev foo /",
  ];
  for (const cmd of allowed) {
    assert.equal(detectUnboundedRootScan(cmd), null, cmd);
  }
});

test("delegation-guard hook blocks unbounded root scan in primary and subagent", async () => {
  const { ctx, toolHooks } = makeCtx(async () => ({ parentID: null }));
  ctx.options = { maxStateful: 2, maxRecon: 3, maxTotal: 4 };
  const dispose = await delegationGuard.setup(ctx);
  const cmd = 'grep -rl "linux-cachyos" / 2>/dev/null | grep -v /proc | head -40';
  await assert.rejects(() => toolHooks["execute.before"](makeShellEvent("ses_primary", cmd)), /unbounded-root-scan|Scan récursif/i);

  const { ctx: ctx2, toolHooks: th2 } = makeCtx(async () => ({ parentID: "ses_parent" }));
  ctx2.options = { maxStateful: 2, maxRecon: 3, maxTotal: 4 };
  await subagentModelGuard.setup(ctx2).catch(() => {});
  const { ctx: ctx3, toolHooks: th3 } = makeCtx(async () => ({ parentID: "ses_parent" }));
  ctx3.options = { maxStateful: 2, maxRecon: 3, maxTotal: 4 };
  await delegationGuard.setup(ctx3);
  await assert.rejects(() => th3["execute.before"](makeShellEvent("ses_sub", cmd)), /unbounded-root-scan|Scan récursif/i);
  await dispose?.();
});

test("detectUnboundedRootScan blocks find and rg variants", () => {
  assert.notEqual(detectUnboundedRootScan('find / -name "*ses_d483*"'), null);
  assert.notEqual(detectUnboundedRootScan('find / -path "*opencode*" -maxdepth 6 -type d'), null);
  assert.notEqual(detectUnboundedRootScan('rg "linux-cachyos" /'), null);
});

test("detectOpenCodeSecretScrape blocks secret scraping", () => {
  const blocked = [
    'cd /home/alice/.local/share/opencode && sqlite3 opencode.db ".tables"',
    'python3 -c "import sqlite3; sqlite3.connect(\'/home/alice/.local/share/opencode/opencode.db\')"',
    "cat ~/.config/opencode/service.json",
    "cat /home/alice/.local/share/opencode/service.json",
  ];
  for (const cmd of blocked) {
    assert.notEqual(detectOpenCodeSecretScrape(cmd), null, cmd);
  }
  const allowed = ['rg "service.json" scripts/', "git status"];
  for (const cmd of allowed) {
    assert.equal(detectOpenCodeSecretScrape(cmd), null, cmd);
  }
});

test("delegation-guard hook blocks secret scrape in subagent and primary", async () => {
  const { ctx, toolHooks } = makeCtx(async () => ({ parentID: "ses_parent" }));
  ctx.options = { maxStateful: 2, maxRecon: 3, maxTotal: 4 };
  await delegationGuard.setup(ctx);
  const cmd = 'cd /home/alice/.local/share/opencode && sqlite3 opencode.db ".tables"';
  await assert.rejects(() => toolHooks["execute.before"](makeShellEvent("ses_sub", cmd)), /opencode-secret-scrape|Accès direct/i);

  const { ctx: ctx2, toolHooks: th2 } = makeCtx(async () => ({ parentID: null }));
  ctx2.options = { maxStateful: 2, maxRecon: 3, maxTotal: 4 };
  await delegationGuard.setup(ctx2);
  await assert.rejects(() => th2["execute.before"](makeShellEvent("ses_primary", cmd)), /opencode-secret-scrape|Accès direct/i);
});

test("detectOpenCodeSecretScrape blocks python sqlite and cat service.json", () => {
  assert.notEqual(detectOpenCodeSecretScrape('python3 -c "import sqlite3; sqlite3.connect(\'/home/alice/.local/share/opencode/opencode.db\')"'), null);
  assert.notEqual(detectOpenCodeSecretScrape("cat ~/.config/opencode/service.json"), null);
  assert.notEqual(detectOpenCodeSecretScrape("cat /home/alice/.local/share/opencode/service.json"), null);
});

test("isOpenCodeSessionControl and isReadOnlyShellCommand behavior", () => {
  assert.equal(isOpenCodeSessionControl('curl -s -X POST "http://127.0.0.1:49374/api/session/ses_abc/interrupt"'), true);
  assert.equal(isOpenCodeSessionControl("ps aux"), false);
  assert.equal(isReadOnlyShellCommand("ps aux"), true);
  assert.equal(isReadOnlyShellCommand('echo hi > /tmp/x'), false);
  assert.equal(isReadOnlyShellCommand('sed -i \'s/a/b/\' f'), false);
  assert.equal(isReadOnlyShellCommand("sudo pacman -U foo.pkg.tar.zst"), false);
});

test("delegation-guard primary session counting and session control exemption", async () => {
  const { ctx, toolHooks } = makeCtx(async () => ({ parentID: null }));
  ctx.options = { maxStateful: 2, maxRecon: 3, maxTotal: 4 };
  await delegationGuard.setup(ctx);

  const sid = "ses_primary";
  // 3 read-only commands classified as recon, all succeed
  for (const cmd of ["uname -a; uptime", "journalctl -k -b -3 --no-pager | head -20", "pacman -Q linux-cachyos"]) {
    await toolHooks["execute.before"](makeShellEvent(sid, cmd));
  }
  // 1 stateful command reaches 4/4 total
  await toolHooks["execute.before"](makeShellEvent(sid, "echo hi > /tmp/x"));
  // session control succeeds even at 4/4 total (exempt!)
  const ctrl = 'curl -s -X POST "http://127.0.0.1:49374/api/session/ses_abc/interrupt"';
  await toolHooks["execute.before"](makeShellEvent(sid, ctrl));
  // another normal call rejects
  await assert.rejects(() => toolHooks["execute.before"](makeShellEvent(sid, "uname -a")), /Délégation obligatoire/i);

  const sid2 = "ses_stateful";
  await toolHooks["execute.before"](makeShellEvent(sid2, "echo hi > /tmp/x"));
  await toolHooks["execute.before"](makeShellEvent(sid2, "sed -i 's/a/b/' f"));
  await assert.rejects(() => toolHooks["execute.before"](makeShellEvent(sid2, "sudo pacman -U foo.pkg.tar.zst")), /stateful: 2\/2/i);
});

test("subagent-model-guard onRetry FreeLimitGoActiveError", async () => {
  const dir = mkdtempSync(join(tmpdir(), "smg-"));
  const cooldownsPath = join(dir, "opencode-cooldowns.json");
  const routerStatePath = join(dir, "router-state.json");
  writeFileSync(routerStatePath, JSON.stringify({ provider_cooldowns: {}, model_cooldowns: {} }));

  const switchCalls = [];
  const sessionHooks = {};
  const ctx = {
    options: {
      opencodeCooldownsPath: cooldownsPath,
      routerStatePath,
      sharedState: false,
      configPath: join(process.cwd(), "opencode/opencode.json.template"),
    },
    location: { directory: dir },
    session: {
      get: async () => ({ agent: "build" }),
      hook: (name, fn) => {
        sessionHooks[name] = fn;
        return Promise.resolve({ dispose: () => {} });
      },
      switchModel: async (args) => {
        switchCalls.push(args);
      },
    },
    tool: {
      hook: (name, fn) => Promise.resolve({ dispose: () => {} }),
    },
    event: { subscribe: () => ({}) },
  };
  const dispose = await subagentModelGuard.setup(ctx);
  const onRetry = sessionHooks["retry"];
  assert.equal(typeof onRetry, "function");

  const event = {
    model: { providerID: "opencode", id: "deepseek-v4.1-flash-free" },
    agent: "build",
    attempt: 1,
    error: { type: "provider.go-active", status: 429, retryAfterMs: 4111000, message: "FreeLimitGoActiveError" },
    sessionID: "ses_test",
  };
  await onRetry(event);

  assert.equal(switchCalls.length, 1);
  assert.notEqual(switchCalls[0].model.providerID, "opencode");
  assert.equal(event.decision?.retry, true);

  const cooldowns = JSON.parse(readFileSync(cooldownsPath, "utf8"));
  assert.ok(cooldowns.model_cooldowns["opencode/deepseek-v4.1-flash-free"], "model cooled");
  assert.equal(cooldowns.provider_cooldowns?.opencode, undefined);

  rmSync(dir, { recursive: true, force: true });
  await dispose?.();
});
