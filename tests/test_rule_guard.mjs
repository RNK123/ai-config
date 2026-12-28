import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  handleReadGuard,
  handleWriteGuard,
  handleEditGuard,
  handleMcpToolTracker,
  handlePostToolUse,
  handleRunCommandGuard,
  handleSwarmGuard,
  handleInvokeSubagentGuard,
  handlePreInvocationGuard,
  readLatestContextInfo,
  checkSecretCommand,
  checkForcePushCommand,
  isProtectedSecretPath,
  capParallelismFlags,
  rewriteBuildOrBenchCommand,
} from '../antigravity/hooks/rule-guard.mjs';
import {
  buildProtectedSecretCmdRe,
  PROTECTED_SECRET_REL_PATHS,
  splitShellChains,
  splitShellPipes,
  extractVerifiedCliToolUsage,
  inspectShellReadBypass,
} from '../antigravity/hooks/rule-guard-shell.mjs';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rule-guard-test-'));
const home = os.homedir();
let convCounter = 0;
function convId() { return `test-conv-${++convCounter}-${Date.now()}`; }
function writeFile(p, lines) { fs.writeFileSync(p, Array.from({ length: lines }, (_, i) => `line ${i + 1}`).join('\n') + '\n'); }
function makeLines(n) { return Array.from({ length: n }, (_, i) => `line ${i + 1}`).join('\n') + '\n'; }

test.after(() => { fs.rmSync(tmpDir, { recursive: true, force: true }); });

// 1. Secret protections
test('secret protections read/write/edit/draft', () => {
  const cid = convId();
  const gemini = path.join(home, '.gemini/config/free-router.env');
  const sshPriv = path.join(home, '.ssh/id_ed25519');
  const sshPub = path.join(home, '.ssh/id_ed25519.pub');
  for (const p of [gemini, sshPriv, sshPub]) {
    // ensure parent exists
  }
  for (const fn of [handleReadGuard, handleWriteGuard, handleEditGuard]) {
    for (const p of [gemini, sshPriv]) {
      const payload = { conversationId: cid, cwd: tmpDir, toolCall: { name: 'x', args: { Path: p, Content: 'x', Edits: [{ Replacement: 'x', Target: '' }] } } };
      const r = fn(payload);
      assert.equal(r.decision, 'deny', `${fn.name} ${p}`);
    }
  }
  // free_write_draft
  const draftRes = handleMcpToolTracker({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_write_draft', Arguments: JSON.stringify({ output_path: gemini, instruction: 'write secret file content now' }) } } });
  assert.equal(draftRes.decision, 'deny');
  const draftRes2 = handleMcpToolTracker({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_write_draft', Arguments: JSON.stringify({ output_path: sshPriv, instruction: 'write secret file content now' }) } } });
  assert.equal(draftRes2.decision, 'deny');
  // pub allowed read
  const pubRead = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: sshPub } } });
  assert.notEqual(pubRead.decision, 'deny');
});

test('checkSecretCommand denials', () => {
  const cwd = tmpDir;
  const denied = [
    'cat ~/.gemini/config/free-router.env',
    'cd ~/.gemini/config && cat free-router.env',
    'source ~/.gemini/config/free-router.env',
    'cat ~/.gemini/config/free-router.e*',
    'printenv',
    'env',
    'python3 -c "import os; print(os.environ)"',
    '/proc/self/environ',
  ];
  for (const cmd of denied) {
    assert.ok(checkSecretCommand(cmd, cwd), cmd);
  }
  assert.equal(checkSecretCommand('ls -la ~/.gemini/config/free-router.env', cwd), null);
});

// 2. read_file non-bypassability
test('read_file unanalyzed whole read denied and repeat denied', () => {
  const f = path.join(tmpDir, 'big350.txt');
  writeFile(f, 350);
  const cid = convId();
  const p1 = { conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f } } };
  const r1 = handleReadGuard(p1);
  assert.equal(r1.decision, 'deny');
  const r2 = handleReadGuard({ ...p1, toolCall: { name: 'read_file', args: { Path: f } } });
  assert.equal(r2.decision, 'deny');
});

test('read_file byteoffset denied', () => {
  const f = path.join(tmpDir, 'big350b.txt');
  writeFile(f, 350);
  const cid = convId();
  const r = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, ByteOffset: 1 } } });
  assert.equal(r.decision, 'deny');
});

test('symlink shares cumulative count', () => {
  const f = path.join(tmpDir, 'big350c.txt');
  const link = path.join(tmpDir, 'link350.txt');
  writeFile(f, 350);
  try { fs.unlinkSync(link); } catch {}
  fs.symlinkSync(f, link);
  const cid = convId();
  const r1 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 130 } } });
  assert.equal(r1.decision, 'deny'); // single cap 120
  // Use allowed 100 then symlink 60 -> cumulative 160 > 150 denied
  const cid2 = convId();
  const a = handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 100 } } });
  assert.equal(a.decision, 'allow');
  const b = handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: link, StartLine: 101, EndLine: 160 } } });
  assert.equal(b.decision, 'deny');
});

test('two distinct 150L files second denied even after analyzing a different file', () => {
  const f0 = path.join(tmpDir, 'other200.txt');
  const f1 = path.join(tmpDir, 'a150.txt');
  const f2 = path.join(tmpDir, 'b150.txt');
  writeFile(f0, 200);
  writeFile(f1, 150);
  writeFile(f2, 150);
  const cid = convId();
  // Analyzing f0 must NOT exempt unanalyzed f1 + f2 from multi-file gating
  const an = handleMcpToolTracker({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_analyze_files', Arguments: JSON.stringify({ paths: [f0], instruction: 'map functions with line numbers' }) } } });
  assert.equal(an.decision, 'allow');
  const r1 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f1, StartLine: 1, EndLine: 65 } } });
  assert.equal(r1.decision, 'allow');
  const r2 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f2, StartLine: 1, EndLine: 65 } } });
  assert.equal(r2.decision, 'deny');
});

test('fake free_analyze_files denied', () => {
  const cid = convId();
  const r = handleMcpToolTracker({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_analyze_files', Arguments: JSON.stringify({ paths: ['/tmp/x'], instruction: 'ok' }) } } });
  assert.equal(r.decision, 'deny');
});

test('valid analyze unlocks targeted slice; posttooluse error unlocks fallback', () => {
  const f = path.join(tmpDir, 'big350d.txt');
  writeFile(f, 350);
  const cid = convId();
  const ok = handleMcpToolTracker({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_analyze_files', Arguments: JSON.stringify({ paths: [f], instruction: 'list functions with lines' }) } } });
  assert.equal(ok.decision, 'allow');
  const slice = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 160 } } });
  assert.equal(slice.decision, 'allow');
  // fallback escape
  const f2 = path.join(tmpDir, 'big350e.txt');
  writeFile(f2, 350);
  const cid2 = convId();
  handlePostToolUse({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_analyze_files', Arguments: JSON.stringify({ paths: [f2], instruction: 'list functions with lines' }) } }, error: 'boom' });
  const whole = handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f2 } } });
  // first denied but sets escape; repeat unlocks
  assert.equal(whole.decision, 'deny');
  const whole2 = handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f2 } } });
  assert.equal(whole2.decision, 'allow');
});

test('concurrency salami slice race', () => {
  const f = path.join(tmpDir, 'big500.txt');
  writeFile(f, 500);
  const cid = convId();
  const slices = [[1,120],[121,240],[241,360],[361,480]];
  const results = slices.map(([s,e]) => {
    const payload = { conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, StartLine: s, EndLine: e } } };
    const input = JSON.stringify(payload);
    const r = spawnSync(process.execPath, ['antigravity/hooks/rule-guard.mjs', 'PreToolUse'], { input, encoding: 'utf8', cwd: process.cwd() });
    try { return JSON.parse(r.stdout); } catch { return {}; }
  });
  const denied = results.filter((r) => r.decision === 'deny').length;
  assert.ok(denied >= 2, `expected >=2 denied, got ${denied}`);
});

// 3. write & edit
test('new files denied even on repeat', () => {
  const cid = convId();
  const f70 = path.join(tmpDir, 'new70.test.js');
  const f120 = path.join(tmpDir, 'new120.txt');
  const c70 = makeLines(70);
  const c120 = makeLines(120);
  const r1 = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f70, Content: c70 } } });
  assert.equal(r1.decision, 'deny');
  const r2 = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f70, Content: c70 } } });
  assert.equal(r2.decision, 'deny');
  const r3 = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f120, Content: c120 } } });
  assert.equal(r3.decision, 'deny');
  const r4 = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f120, Content: c120 } } });
  assert.equal(r4.decision, 'deny');
});

test('append true on non-existent denied', () => {
  const cid = convId();
  const f = path.join(tmpDir, 'append120.txt');
  const r = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f, Content: makeLines(120), Append: true } } });
  assert.equal(r.decision, 'deny');
});

test('stub then overwrite/edit denied', () => {
  const cid = convId();
  const f = path.join(tmpDir, 'stub150.txt');
  const stub = 'x\n';
  const w = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f, Content: stub } } });
  assert.equal(w.decision, 'allow');
  const ow = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f, Content: makeLines(150) } } });
  assert.equal(ow.decision, 'deny');
  // edit path: create stub then edit +120
  const f2 = path.join(tmpDir, 'stubedit.txt');
  handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: f2, Content: stub } } });
  const ed = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: f2, Edits: [{ Replacement: makeLines(121), Target: '' }] } } });
  assert.equal(ed.decision, 'deny');
});

test('free_write_draft unlocks only target file', () => {
  const cid = convId();
  const a = path.join(tmpDir, 'draftA.txt');
  const b = path.join(tmpDir, 'draftB.txt');
  handleMcpToolTracker({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_write_draft', Arguments: JSON.stringify({ output_path: a, instruction: 'detailed spec for A output' }) } } });
  const ra = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: a, Content: makeLines(120) } } });
  assert.equal(ra.decision, 'allow');
  const rb = handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: b, Content: makeLines(120) } } });
  assert.equal(rb.decision, 'deny');
});

test('pre-existing file edit allowed', () => {
  const cid = convId();
  const f = path.join(tmpDir, 'preexisting.txt');
  writeFile(f, 10);
  const r = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: f, Edits: [{ Replacement: makeLines(201), Target: 'x' }] } } });
  assert.equal(r.decision, 'allow');
});

// 4. shell bypass
test('shell read bypass denied', () => {
  const f = path.join(tmpDir, 'big350shell.txt');
  writeFile(f, 350);
  const cid = convId();
  const cmds = [
    `cat ${f}`,
    `nl -ba ${f}`,
    `head -n 300 ${f}`,
    `sed -n '1,300p' ${f}`,
    `rtk read ${f}`,
    `python3 -c "print(open('${f}').read())"`,
  ];
  for (const cmd of cmds) {
    const r = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: cmd } } });
    assert.equal(r.decision, 'deny', cmd);
  }
  const allowed = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: `head -n 20 ${f}` } } });
  assert.equal(allowed.decision, 'allow');
  // rtk hook rewrites head/tail into `rtk read <file> --head-lines/--tail-lines N`:
  // bounded rtk read slices must match head/tail budgets while unbounded/oversized rtk read stays denied.
  for (const okCmd of [
    `rtk read ${f} --head-lines 30`,
    `rtk read ${f} --tail-lines 25`,
    `rtk read ${f} -m 20`,
    `rtk read ${f} --max-lines=20`,
    `rtk read -l minimal ${f} --head-lines 30`,
    `rtk rg -n "line" ${f} && rtk read ${f} --head-lines 30`,
  ]) {
    const r = handleRunCommandGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: okCmd } } });
    assert.equal(r.decision, 'allow', okCmd);
  }
  for (const badCmd of [
    `rtk read ${f} --head-lines 300`,
    `rtk read ${f} --tail-lines 300`,
    `rtk read ${f} -m 300`,
    `rtk read -l minimal ${f}`,
  ]) {
    const r = handleRunCommandGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: badCmd } } });
    assert.equal(r.decision, 'deny', badCmd);
  }
});

test('heredoc writes denied', () => {
  const cid = convId();
  const f1 = path.join(tmpDir, 'new_big.py');
  const f2 = path.join(tmpDir, 'new_spec.test.js');
  const cmd1 = `cat <<'EOF' > ${f1}\n${makeLines(120)}EOF`;
  const cmd2 = `tee ${f2} <<'EOF'\n${makeLines(70)}EOF`;
  const r1 = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: cmd1 } } });
  assert.equal(r1.decision, 'deny');
  const r2 = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: cmd2 } } });
  assert.equal(r2.decision, 'deny');
});

test('fake analyze echo does not unlock; real unlocks; chained denied', () => {
  const f = path.join(tmpDir, 'bigpy.txt');
  writeFile(f, 350);
  const cid = convId();
  const fake = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: `echo "free-router analyze -i 'fake question here' ${f}"` } } });
  assert.equal(fake.decision, 'allow');
  const real = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f}` } } });
  assert.equal(real.decision, 'allow');
  const chained = handleRunCommandGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} && cat ${f}` } } });
  assert.equal(chained.decision, 'deny');
});

// 5. codegraph, build/bench, force-push, swarm/subagent
test('codegraph rg gating', () => {
  const repo = path.join(tmpDir, 'repo');
  fs.mkdirSync(path.join(repo, '.codegraph'), { recursive: true });
  fs.writeFileSync(path.join(repo, '.codegraph', 'codegraph.db'), '');
  fs.writeFileSync(path.join(repo, 'single.js'), 'foo\n');
  const cid = convId();
  const first = handleRunCommandGuard({ conversationId: cid, cwd: repo, toolCall: { name: 'run_command', args: { CommandLine: 'rg "foo|bar" single.js' } } });
  assert.equal(first.decision, 'allow');
  const firstRepoWide = handleRunCommandGuard({ conversationId: cid, cwd: repo, toolCall: { name: 'run_command', args: { CommandLine: 'rg "foo|bar" .' } } });
  assert.equal(firstRepoWide.decision, 'allow');
  const secondRepoWide = handleRunCommandGuard({ conversationId: cid, cwd: repo, toolCall: { name: 'run_command', args: { CommandLine: 'rg "baz|qux" .' } } });
  assert.equal(secondRepoWide.decision, 'deny');
  handleMcpToolTracker({ conversationId: cid, cwd: repo, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'codegraph', ToolName: 'codegraph_explore', Arguments: JSON.stringify({ query: 'foo' }) } } });
  const third = handleRunCommandGuard({ conversationId: cid, cwd: repo, toolCall: { name: 'run_command', args: { CommandLine: 'rg "foo|bar" .' } } });
  assert.equal(third.decision, 'allow');
});

test('capParallelismFlags', () => {
  assert.equal(capParallelismFlags('echo "cargo test -j12"'), 'echo "cargo test -j12"');
  assert.match(capParallelismFlags('cmd --jobs=12'), /--jobs=4/);
  assert.match(capParallelismFlags('cmd --max-workers=8'), /--max-workers=4/);
  assert.match(capParallelismFlags('cmd -j$(nproc)'), /-j4/);
});

test('rewrite build/bench', () => {
  assert.ok(rewriteBuildOrBenchCommand('echo bg-build && cargo test')?.includes('bg-build'));
  const pytest = rewriteBuildOrBenchCommand('python3 -m pytest tests/');
  assert.ok(pytest?.includes('bg-build'));
  const bench = rewriteBuildOrBenchCommand('cargo bench');
  assert.ok(bench?.includes('bench-run'));
});

test('force push ask', () => {
  const a = handleRunCommandGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: 'git push --force' } } });
  assert.equal(a.decision, 'ask');
  const b = handleRunCommandGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin +main' } } });
  assert.equal(b.decision, 'ask');
});

test('swarm/subagent model blocks', () => {
  const blocked = ['Carbon', 'Opus', 'Helium xHigh'];
  for (const m of blocked) {
    const r1 = handleSwarmGuard({ toolCall: { name: 'swarm', args: { action: 'add', name: 'worker', model: m, brief: 'x' } } });
    assert.equal(r1.decision, 'deny');
    const r2 = handleInvokeSubagentGuard({ toolCall: { name: 'invoke_subagent', args: { TypeName: 'general', Model: m } } });
    assert.equal(r2.decision, 'deny');
  }
  // parallel inherit blocked
  const cid = convId();
  const first = handleInvokeSubagentGuard({ conversationId: cid, toolCall: { name: 'invoke_subagent', args: { TypeName: 'general', Model: 'inherit' } } });
  assert.equal(first.decision, 'allow');
  const second = handleInvokeSubagentGuard({ conversationId: cid, toolCall: { name: 'invoke_subagent', args: { TypeName: 'general', Model: 'inherit' } } });
  assert.equal(second.decision, 'deny');
  const flash = handleInvokeSubagentGuard({ conversationId: cid, toolCall: { name: 'invoke_subagent', args: { TypeName: 'general', Model: 'flash' } } });
  assert.equal(flash.decision, 'allow');
});

// 6. Phase 2 regression tests
function stateFileForTest(cid) {
  const safe = crypto.createHash('sha256').update(String(cid || 'default')).digest('hex').slice(0, 32);
  const stateDir = process.env.RULE_GUARD_STATE_DIR || path.join(os.tmpdir(), `agy-rule-guard-${process.getuid?.() ?? 'user'}`);
  return path.join(stateDir, `${safe}.json`);
}

test('stale lock takeover succeeds; contended live lock fails closed without mutating state', () => {
  const f = path.join(tmpDir, 'lock_test.txt');
  writeFile(f, 350);

  // Stale lock with dead PID + old mtime should be reaped cleanly.
  const cidStale = convId();
  const statePathStale = stateFileForTest(cidStale);
  const lockPathStale = `${statePathStale}.lock`;
  fs.mkdirSync(path.dirname(statePathStale), { recursive: true, mode: 0o700 });
  fs.writeFileSync(lockPathStale, `99999999:${Date.now() - 20_000}:deadbeef\n`, { mode: 0o600 });
  const oldTime = new Date(Date.now() - 15_000);
  fs.utimesSync(lockPathStale, oldTime, oldTime);
  const okSlice = handleReadGuard({
    conversationId: cidStale,
    cwd: tmpDir,
    toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 60 } },
  });
  assert.equal(okSlice.decision, 'allow');
  assert.equal(fs.existsSync(lockPathStale), false);

  // Fresh lock held by live PID must NOT be stolen and must fail closed without creating/mutating state.
  const cidLive = convId();
  const statePathLive = stateFileForTest(cidLive);
  const lockPathLive = `${statePathLive}.lock`;
  fs.mkdirSync(path.dirname(statePathLive), { recursive: true, mode: 0o700 });
  const liveToken = `${process.pid}:${Date.now()}:livetoken\n`;
  fs.writeFileSync(lockPathLive, liveToken, { mode: 0o600 });
  try {
    const blocked = handleReadGuard({
      conversationId: cidLive,
      cwd: tmpDir,
      toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 60 } },
    });
    assert.equal(blocked.decision, 'deny');
    assert.match(blocked.reason, /lock/i);
    assert.equal(fs.existsSync(statePathLive), false);
    assert.equal(fs.readFileSync(lockPathLive, 'utf8'), liveToken);
  } finally {
    fs.rmSync(lockPathLive, { force: true });
    fs.rmSync(statePathLive, { force: true });
  }
});

test('chained failing command after free-router analyze does not unlock fallback', () => {
  const f = path.join(tmpDir, 'chain_fail.txt');
  writeFile(f, 350);
  const cid = convId();
  // Chained && false must NOT mark freeRouterFailed.
  handlePostToolUse({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'run_command',
      args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} && false` },
    },
    error: 'exit code 1',
  });
  const r1 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f } } });
  const r2 = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f } } });
  assert.equal(r1.decision, 'deny');
  assert.equal(r2.decision, 'deny');

  // Standalone failing free-router command MUST unlock 1-repeat fallback.
  const cid2 = convId();
  handlePostToolUse({
    conversationId: cid2,
    cwd: tmpDir,
    toolCall: {
      name: 'run_command',
      args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f}` },
    },
    error: 'rate limit',
  });
  const s1 = handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f } } });
  const s2 = handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f } } });
  assert.equal(s1.decision, 'deny');
  assert.equal(s2.decision, 'allow');
});

test('single & backgrounding and |& pipes split cleanly without bypassing read guard', () => {
  const f = path.join(tmpDir, 'amp_pipe.txt');
  writeFile(f, 350);

  assert.deepEqual(splitShellChains(`free-router analyze -i "q" ${f} & cat ${f}`), [
    `free-router analyze -i "q" ${f}`,
    `cat ${f}`,
  ]);
  assert.deepEqual(splitShellChains(`cmd 2>&1 &>/dev/null &>>out.log & cat ${f}`), [
    'cmd 2>&1 &>/dev/null &>>out.log',
    `cat ${f}`,
  ]);
  assert.deepEqual(splitShellPipes(`free-router analyze -i "q" ${f} |& cat ${f}`), [
    `free-router analyze -i "q" ${f}`,
    `cat ${f}`,
  ]);

  const cid = convId();
  const bg = handleRunCommandGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} & cat ${f}` } },
  });
  assert.equal(bg.decision, 'deny');

  const pipeAmp = handleRunCommandGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} |& cat ${f}` } },
  });
  assert.equal(pipeAmp.decision, 'deny');

  const redirOk = handleRunCommandGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} 2>&1` } },
  });
  assert.equal(redirOk.decision, 'allow');
});

test('free_analyze_files denies secrets and nonexistent files', () => {
  const cid = convId();
  const secret = path.join(home, '.gemini/config/free-router.env');
  const missing = path.join(tmpDir, 'does_not_exist_999.txt');
  const rSecret = handleMcpToolTracker({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_analyze_files',
        Arguments: JSON.stringify({ paths: [secret], instruction: 'inspect secret file contents' }),
      },
    },
  });
  assert.equal(rSecret.decision, 'deny');

  const rMissing = handleMcpToolTracker({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_analyze_files',
        Arguments: JSON.stringify({ paths: [missing], instruction: 'inspect missing file contents' }),
      },
    },
  });
  assert.equal(rMissing.decision, 'deny');
});

test('secret backup/temp suffixes and CLI free-router draft secret path blocked', () => {
  const variants = [
    path.join(home, '.gemini/config/free-router.env.bak'),
    path.join(home, '.gemini/config/free-router.env~'),
    path.join(home, '.config/opencode/service.json.tmp'),
    path.join(home, '.gemini/.env.old'),
    path.join(home, '.netrc.orig'),
    path.join(home, '.ssh/id_ed25519~'),
    path.join(home, '.ssh/id_ed25519.bak'),
  ];
  for (const p of variants) {
    assert.equal(isProtectedSecretPath(p, tmpDir), true, `expected protected: ${p}`);
    const r = handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: p } } });
    assert.equal(r.decision, 'deny', `read_file should deny ${p}`);
  }
  assert.equal(isProtectedSecretPath(path.join(home, '.ssh/id_ed25519.pub~'), tmpDir), false);

  const secretBak = path.join(home, '.gemini/config/free-router.env.bak');
  const cli = extractVerifiedCliToolUsage(
    `free-router draft -o ${secretBak} -i "write backup secret configuration content"`,
    tmpDir
  );
  assert.deepEqual(cli.draftPaths, []);
});

test('121-180L file allows whole first read; >180L unanalyzed denied', () => {
  const f150 = path.join(tmpDir, 'mid150.txt');
  const f200 = path.join(tmpDir, 'big200.txt');
  writeFile(f150, 150);
  writeFile(f200, 200);
  const r1 = handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f150 } } });
  assert.equal(r1.decision, 'allow');
  const r2 = handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f200 } } });
  assert.equal(r2.decision, 'deny');
});

test('free-router step output.txt allowed without recursive analyze while normal output.txt stays guarded', () => {
  const stepDir = path.join(tmpDir, '.system_generated', 'steps', '12');
  const stepDir2 = path.join(tmpDir, '.system_generated', 'steps', '13');
  fs.mkdirSync(stepDir, { recursive: true });
  fs.mkdirSync(stepDir2, { recursive: true });
  const frOut = path.join(stepDir, 'output.txt');
  const normalOut = path.join(stepDir2, 'output.txt');
  fs.writeFileSync(frOut, makeLines(260) + '\n[free-router: opencode-go/beam-contributor]\n');
  fs.writeFileSync(normalOut, makeLines(260) + '\nplain shell output\n');
  const rFr = handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: frOut } } });
  assert.equal(rFr.decision, 'allow');
  const rNorm = handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: normalOut } } });
  assert.equal(rNorm.decision, 'deny');
});

test('bulk multi-file edit nudges free_agent_task, caps surgical overrides (no 15m blanket bypass), and unlocks after agent call', () => {
  const files = ['e1.js', 'e2.js', 'e3.js', 'e4.js', 'e5.js'].map((n) => {
    const p = path.join(tmpDir, n);
    writeFile(p, 20);
    return p;
  });
  const cid = convId();
  assert.equal(handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[0], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } }).decision, 'allow');
  assert.equal(handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[1], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } }).decision, 'allow');
  // 3rd file pushes total changed >= 100L -> denied once with free_agent_task guidance
  const r3 = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[2], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } });
  assert.equal(r3.decision, 'deny');
  assert.match(r3.reason || '', /free_agent_task/);
  // 1-repeat override allows ONLY this edit (override 1/2, no blanket 15m bypass)
  const r3Repeat = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[2], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } });
  assert.equal(r3Repeat.decision, 'allow');
  // 4th file is still denied on first try (no blanket bypass), then allowed via override 2/2
  const r4 = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[3], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } });
  assert.equal(r4.decision, 'deny');
  assert.equal(handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[3], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } }).decision, 'allow');
  // 5th file exceeds 2-override cap: even repeating stays denied until free_agent_task runs
  const r5 = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[4], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } });
  assert.equal(r5.decision, 'deny');
  assert.equal(handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[4], Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } }).decision, 'deny');

  // Calling free_agent_task unlocks cleanly in a fresh conversation
  const cid2 = convId();
  assert.equal(handleMcpToolTracker({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'call_mcp_tool', args: { ServerName: 'free-router', ToolName: 'free_agent_task', Arguments: JSON.stringify({ workspace_dir: tmpDir, task: 'apply refactor' }) } } }).decision, 'allow');
  for (const fp of files) {
    assert.equal(handleEditGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: fp, Edits: [{ Target: 'line1', Replacement: makeLines(60) }] } } }).decision, 'allow');
  }
});

test('swarm and self subagent briefs inject complete Tier 0 free-router footer', () => {
  const sw = handleSwarmGuard({ cwd: tmpDir, toolCall: { name: 'swarm', args: { action: 'add', name: 'fixer', model: 'gemini-helium-low', brief: 'Fix module A' } } });
  assert.equal(sw.decision, 'allow');
  assert.match(sw.overwrite?.brief || '', /free-router analyze -i/);
  assert.match(sw.overwrite?.brief || '', /free-router agent/);
  assert.match(sw.overwrite?.brief || '', /free-router ask --diff-range/);

  const subSelf = handleInvokeSubagentGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'invoke_subagent', args: { TypeName: 'self', Model: 'flash', Prompt: 'Implement helper' } } });
  assert.equal(subSelf.decision, 'allow');
  assert.match(subSelf.overwrite?.Prompt || '', /free_analyze_files/);
  assert.match(subSelf.overwrite?.Prompt || '', /free_agent_task/);

  const subResearch = handleInvokeSubagentGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'invoke_subagent', args: { TypeName: 'research', Model: 'flash', Prompt: 'Explore codebase' } } });
  assert.equal(subResearch.decision, 'allow');
  assert.equal(subResearch.overwrite, undefined);
});

test('fast-syntax-check omits raw Python SyntaxError line text', () => {
  const badPy = path.join(tmpDir, 'bad_secret.py');
  fs.writeFileSync(badPy, 'SECRET_TOKEN = "super_secret_xyz" (\n');
  const r = spawnSync(process.execPath, ['antigravity/hooks/fast-syntax-check.mjs'], {
    input: JSON.stringify({ cwd: tmpDir, toolCall: { args: { Path: badPy } } }),
    encoding: 'utf8',
    cwd: process.cwd(),
  });
  const out = JSON.parse(r.stdout || '{}');
  assert.match(out.overwriteResult || '', /SyntaxError/);
  assert.doesNotMatch(out.overwriteResult || '', /super_secret_xyz/);
});

test('Step 4 regressions: Neon xHigh coordinator-only, subagent msg, COMPACT no false-reset, single-source secret regex', () => {
  // 1. Neon (xHigh) denied for swarm workers, allowed for coordinator model switch
  const wAdd = handleSwarmGuard({ toolCall: { name: 'swarm', args: { action: 'add', name: 'deep', model: 'Gemini Neon (xHigh)', brief: 'Audit' } } });
  assert.equal(wAdd.decision, 'deny');
  assert.match(wAdd.reason || '', /coordinator-only/i);
  const wMod = handleSwarmGuard({ toolCall: { name: 'swarm', args: { action: 'model', name: 'deep', model: 'Neon (xHigh)' } } });
  assert.equal(wMod.decision, 'deny');
  const coordMod = handleSwarmGuard({ toolCall: { name: 'swarm', args: { action: 'model', name: 'coordinator', model: 'Neon (xHigh)' } } });
  assert.equal(coordMod.decision, 'allow');

  // 2. InvokeSubagentGuard forbidden model recommends flash_lite / flash (not Helium/Neon)
  const subDeny = handleInvokeSubagentGuard({ toolCall: { name: 'invoke_subagent', args: { TypeName: 'self', Model: 'Opus' } } });
  assert.equal(subDeny.decision, 'deny');
  assert.match(subDeny.reason || '', /flash_lite/);
  assert.match(subDeny.reason || '', /flash/);
  assert.doesNotMatch(subDeny.reason || '', /Helium\/Neon/);

  // 3. hasCap rejects stale 140k-only briefs
  const sw140 = handleSwarmGuard({
    cwd: tmpDir,
    toolCall: {
      name: 'swarm',
      args: { action: 'add', name: 'w1', model: 'Helium (Low)', brief: 'Use free-router analyze -i, free-router agent, bg-build, stay under 140k.' },
    },
  });
  assert.equal(sw140.decision, 'allow');
  assert.match(sw140.overwrite?.brief || '', /stay < 200K tokens/);

  // 4. COMPACT false-reset fix: CHECKPOINT/SUMMARY and token-less tail do NOT reset context; COMPACTION resets; 230K fires
  const cid = convId();
  const trPath = path.join(tmpDir, 'transcript.jsonl');
  fs.writeFileSync(
    trPath,
    JSON.stringify({ type: 'PLANNER_RESPONSE', input_tokens: 186000, cache_read_tokens: 0 }) + '\n' +
    JSON.stringify({ type: 'CHECKPOINT', note: 'turn checkpoint' }) + '\n' +
    JSON.stringify({ type: 'SUMMARY', note: 'status summary' }) + '\n'
  );
  assert.deepEqual(readLatestContextInfo(trPath), { tokens: 186000, compacted: false });
  const w185 = handlePreInvocationGuard({ conversationId: cid, transcriptPath: trPath });
  assert.match(w185.injectSteps?.[0]?.systemMessage?.systemMessage || '', /186K \/ 200K/);

  // Real COMPACTION resets state so subsequent 232K fires 230K mid-turn cap
  fs.appendFileSync(trPath, JSON.stringify({ type: 'COMPACTION' }) + '\n');
  assert.deepEqual(readLatestContextInfo(trPath), { tokens: 0, compacted: true });
  handlePreInvocationGuard({ conversationId: cid, transcriptPath: trPath });
  fs.appendFileSync(trPath, JSON.stringify({ type: 'PLANNER_RESPONSE', input_tokens: 232000, cache_read_tokens: 0 }) + '\n');
  const w230 = handlePreInvocationGuard({ conversationId: cid, transcriptPath: trPath });
  assert.match(w230.injectSteps?.[0]?.systemMessage?.systemMessage || '', /230K/);

  // 5. buildProtectedSecretCmdRe derives patterns from PROTECTED_SECRET_REL_PATHS (including backups)
  const customRe = buildProtectedSecretCmdRe([...PROTECTED_SECRET_REL_PATHS, '.config/custom/token.secret']);
  assert.ok(customRe.test('cat ~/.config/custom/token.secret'));
  assert.ok(customRe.test('cat ~/.config/custom/token.secret.bak'));
  assert.ok(customRe.test('cat ~/.gemini/config/free-router.env.bak'));
  assert.ok(customRe.test('cat ~/.gemini/config/free-router.e*'));
});

test('inline env access allows safe single-key reads and blocks dumps/secrets/dynamic keys', () => {
  // Safe single-key reads allowed
  assert.equal(checkSecretCommand(`python3 -c 'import os; print(os.environ["HOME"])'`), null);
  assert.equal(checkSecretCommand(`python3 -c 'import os; print(os.environ.get("XDG_CONFIG_HOME", ""))'`), null);
  assert.equal(checkSecretCommand(`python3 -c 'import os; print(os.getenv("LANG", "C"))'`), null);
  assert.equal(checkSecretCommand(`node -e 'console.log(process.env.HOME)'`), null);
  assert.equal(checkSecretCommand(`node -e 'console.log(process.env["PATH"])'`), null);
  assert.equal(checkSecretCommand(`python3 -c 'import os; print(os.environ.get("LC_ALL"))'`), null);
  assert.equal(checkSecretCommand(`python3 -c 'import os; print(os.environ.get("AGY_ACCOUNT"))'`), null);

  // Bare dumps, dynamic keys, unknown vars, secret vars, and mixed safe+dump all blocked
  assert.ok(checkSecretCommand(`python3 -c 'import os; print(dict(os.environ))'`));
  assert.ok(checkSecretCommand(`python3 -c 'import os; print(os.environ)'`));
  assert.ok(checkSecretCommand(`node -e 'console.log(JSON.stringify(process.env))'`));
  assert.ok(checkSecretCommand(`node -e 'console.log(Object.keys(process.env))'`));
  assert.ok(checkSecretCommand(`python3 -c 'import os; k="HOME"; print(os.environ[k])'`));
  assert.ok(checkSecretCommand(`python3 -c 'import os; print(os.environ["OPENAI_API_KEY"])'`));
  assert.ok(checkSecretCommand(`python3 -c 'import os; print(os.environ["UNKNOWN_VAR"])'`));
  assert.ok(checkSecretCommand(`node -e 'console.log(process.env.AGY_API_KEY)'`));
  assert.ok(checkSecretCommand(`python3 -c 'import os; print(os.environ["HOME"], os.environ)'`));
  assert.ok(checkSecretCommand(`python3 -c 'import os; print(os.environ.get("HOME", os.environ))'`));
  assert.ok(checkSecretCommand(`node -e 'console.log(process.env.HOME_SECRET)'`));
});

test('inline read path extraction ignores non-path literals and PostToolUse unlocks free-router analyze', () => {
  const bigFile = path.join(tmpDir, 'big_inline.txt');
  const noiseFile = path.join(tmpDir, 'noise_literal.txt');
  writeFile(bigFile, 220);
  writeFile(noiseFile, 220);
  const cmd = `python3 -c 'from pathlib import Path; s = Path("${bigFile}").read_text(); print("${noiseFile}")'`;
  const reads = inspectShellReadBypass(cmd, tmpDir);
  assert.equal(reads.length, 1);
  assert.equal(reads[0].resolved, bigFile);

  // Successful PostToolUse on run_command `free-router analyze` refreshes analyzedFiles credit
  const cid = convId();
  const analyzedTarget = path.join(tmpDir, 'async_analyzed.txt');
  writeFile(analyzedTarget, 220);
  handlePostToolUse({
    conversationId: cid,
    toolCall: {
      name: 'run_command',
      arguments: {
        CommandLine: `~/.local/bin/free-router analyze -i "summarize structure and key lines" "${analyzedTarget}"`,
        cwd: tmpDir,
      },
    },
    result: { exitCode: 0 },
  });
  const readRes = handleReadGuard({
    conversationId: cid,
    toolCall: {
      name: 'read_file',
      arguments: { Path: analyzedTarget, StartLine: 1, EndLine: 150 },
    },
  });
  assert.equal(readRes.decision, 'allow', 'analyzed file slice <= 160L should be allowed after PostToolUse');
});

test('analyzed file shell read gives accurate message and allows 1-repeat override; unanalyzed shell and secrets stay blocked', () => {
  const f = path.join(tmpDir, 'big350_shell_analyzed.txt');
  writeFile(f, 350);

  // 1. Unanalyzed shell read stays 100% blocked even on repeat, with the unanalyzed message
  const cidUnanalyzed = convId();
  const u1 = handleRunCommandGuard({
    conversationId: cidUnanalyzed,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${f}` } },
  });
  const u2 = handleRunCommandGuard({
    conversationId: cidUnanalyzed,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${f}` } },
  });
  assert.equal(u1.decision, 'deny');
  assert.equal(u2.decision, 'deny');
  assert.match(u1.reason, /stay BLOCKED until free_analyze_files runs/);

  // 2. Protected secrets via shell stay 100% blocked even on repeat
  const secretEnv = path.join(home, '.gemini/config/free-router.env');
  const s1 = handleRunCommandGuard({
    conversationId: cidUnanalyzed,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${secretEnv}` } },
  });
  const s2 = handleRunCommandGuard({
    conversationId: cidUnanalyzed,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${secretEnv}` } },
  });
  assert.equal(s1.decision, 'deny');
  assert.equal(s2.decision, 'deny');

  // 3. After free_analyze_files, shell read > cap emits accurate message (NOT false 'stay BLOCKED')
  //    and allows a 1-repeat override, then re-arms on a 3rd attempt
  const cid = convId();
  const analyzed = handleMcpToolTracker({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_analyze_files',
        Arguments: JSON.stringify({ paths: [f], instruction: 'map sections with exact line numbers' }),
      },
    },
  });
  assert.equal(analyzed.decision, 'allow');

  const a1 = handleRunCommandGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${f}` } },
  });
  assert.equal(a1.decision, 'deny');
  assert.doesNotMatch(a1.reason, /stay BLOCKED until free_analyze_files runs/);
  assert.match(a1.reason, /already analyzed via free_analyze_files/);
  assert.match(a1.reason, /repeat this exact command once to override/);

  const a2 = handleRunCommandGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${f}` } },
  });
  assert.equal(a2.decision, 'allow', '1-repeat override should allow shell read of already-analyzed file');

  const a3 = handleRunCommandGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${f}` } },
  });
  assert.equal(a3.decision, 'deny', '1-repeat override must be consumed after one use');
});

test('4-file edit_file gate requires >= 80L total touched (tiny surgical fixes stay allowed)', () => {
  const files = ['s1.js', 's2.js', 's3.js', 's4.js'].map((n) => {
    const p = path.join(tmpDir, n);
    writeFile(p, 20);
    return p;
  });
  const cidTiny = convId();
  for (const fp of files) {
    const r = handleEditGuard({
      conversationId: cidTiny,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: fp, Edits: [{ Target: 'line1', Replacement: makeLines(10) }] } },
    });
    assert.equal(r.decision, 'allow', `tiny surgical edit on ${path.basename(fp)} (<80L total) must stay allowed`);
  }

  const cidBig = convId();
  for (let i = 0; i < 3; i++) {
    assert.equal(
      handleEditGuard({
        conversationId: cidBig,
        cwd: tmpDir,
        toolCall: { name: 'edit_file', args: { Path: files[i], Edits: [{ Target: 'line1', Replacement: makeLines(25) }] } },
      }).decision,
      'allow'
    );
  }
  const r4 = handleEditGuard({
    conversationId: cidBig,
    cwd: tmpDir,
    toolCall: { name: 'edit_file', args: { Path: files[3], Edits: [{ Target: 'line1', Replacement: makeLines(25) }] } },
  });
  assert.equal(r4.decision, 'deny', '4th file reaching >=80L total must nudge free_agent_task');
  assert.match(r4.reason || '', /free_agent_task/);
});

test('.system_generated/swarm stays exempt; command output.txt is gated while non-output host files stay slice-exempt', () => {
  const swarmDir = path.join(tmpDir, '.system_generated', 'swarm');
  const stepDir = path.join(tmpDir, '.system_generated', 'steps', '159');
  fs.mkdirSync(swarmDir, { recursive: true });
  fs.mkdirSync(stepDir, { recursive: true });
  const members = path.join(swarmDir, 'members.json');
  const stepOut = path.join(stepDir, 'output.txt');
  writeFile(members, 150);
  writeFile(stepOut, 150);

  const cidMembers = convId();
  assert.equal(
    handleReadGuard({ conversationId: cidMembers, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: members } } }).decision,
    'allow'
  );

  const cidOut = convId();
  assert.equal(
    handleReadGuard({ conversationId: cidOut, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: stepOut } } }).decision,
    'deny',
    'whole-file reads of large command output.txt must be steered to free_analyze_files'
  );
  assert.equal(
    handleReadGuard({ conversationId: cidOut, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: stepOut, StartLine: 1, EndLine: 40 } } }).decision,
    'allow',
    'narrow verification slices of command output stay allowed'
  );

  // Non-output host-generated files stay exempt from cumulative slice caps
  const bigStep = path.join(stepDir, 'big_output.txt');
  writeFile(bigStep, 300);
  const cidHost = convId();
  assert.equal(
    handleReadGuard({ conversationId: cidHost, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: bigStep, StartLine: 1, EndLine: 100 } } }).decision,
    'allow'
  );
  assert.equal(
    handleReadGuard({ conversationId: cidHost, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: bigStep, StartLine: 101, EndLine: 200 } } }).decision,
    'allow'
  );
});

test('narrow <= 60L surgical read_file slices with explicit bounds allowed across 2 unanalyzed files; > 60L blocked', () => {
  const fa = path.join(tmpDir, 'surg_a.js');
  const fb = path.join(tmpDir, 'surg_b.js');
  writeFile(fa, 200);
  writeFile(fb, 200);

  const cidNarrow = convId();
  assert.equal(
    handleReadGuard({ conversationId: cidNarrow, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: fa, StartLine: 10, EndLine: 60 } } }).decision,
    'allow'
  );
  assert.equal(
    handleReadGuard({ conversationId: cidNarrow, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: fb, StartLine: 110, EndLine: 165 } } }).decision,
    'allow'
  );

  const cidWide = convId();
  assert.equal(
    handleReadGuard({ conversationId: cidWide, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: fa, StartLine: 1, EndLine: 65 } } }).decision,
    'allow'
  );
  const rWide2 = handleReadGuard({ conversationId: cidWide, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: fb, StartLine: 1, EndLine: 65 } } });
  assert.equal(rWide2.decision, 'deny', 'slices > 60L across 2 unanalyzed files must still trigger free_analyze_files');
});

test('handleSwarmGuard blocks helium-xhigh, enforces <= 2 Neon workers per swarm, and pins monitor to helium-low', () => {
  const cid = convId();

  // Helium xHigh & tiered-xhigh blocked
  for (const badModel of ['gemini-helium-xhigh', 'gemini-helium-tiered-xhigh']) {
    const r = handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'worker-x', model: badModel, brief: 'Work' } },
    });
    assert.equal(r.decision, 'deny', `${badModel} must be blocked`);
  }

  // Monitor must be pinned strictly to helium-low
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'monitor', model: 'gemini-helium-medium', brief: 'Watch' } },
    }).decision,
    'deny'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'monitor-1', brief: 'Watch' } },
    }).decision,
    'deny'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'monitor', model: 'gemini-helium-low', brief: 'Watch' } },
    }).decision,
    'allow'
  );

  // <= 2 Neon workers per swarm; 3rd denied
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'neon-a', model: 'gemini-4-neon-low', brief: 'Core A' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'neon-b', model: 'gemini-4-neon-medium', brief: 'Core B' } },
    }).decision,
    'allow'
  );
  const r3 = handleSwarmGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'add', name: 'neon-c', model: 'gemini-4-neon-low', brief: 'Core C' } },
  });
  assert.equal(r3.decision, 'deny', '3rd distinct Neon worker must be blocked');
  assert.match(r3.reason || '', /caps Neon workers at 2/);

  // Quota-recovery model switch remains allowed for non-xhigh targets
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'model', name: 'fixer', model: 'gemini-4-neon-low' } },
    }).decision,
    'allow'
  );
});

test('swarm worker transcript emits CLI-only hints without call_mcp_tool across read/write/edit/codegraph', () => {
  const swarmTp = path.join(tmpDir, 'swarm-worker-transcript.jsonl');
  fs.writeFileSync(
    swarmTp,
    JSON.stringify({
      type: 'SYSTEM_MESSAGE',
      content: 'You have just started. Your assignment (recorded on the board as #9 for @fix-worker):\nDo work',
    }) + '\n'
  );
  const subTp = path.join(tmpDir, 'subagent-transcript.jsonl');
  fs.writeFileSync(
    subTp,
    JSON.stringify({ type: 'SYSTEM_MESSAGE', content: 'Open https://example.com in browser' }) + '\n'
  );

  const cidSwarm = convId();
  handlePreInvocationGuard({ conversationId: cidSwarm, transcriptPath: swarmTp });

  const bigFile = path.join(tmpDir, 'swarm_big.js');
  writeFile(bigFile, 250);
  const rRead = handleReadGuard({
    conversationId: cidSwarm,
    cwd: tmpDir,
    toolCall: { name: 'read_file', args: { Path: bigFile } },
  });
  assert.equal(rRead.decision, 'deny');
  assert.match(rRead.reason || '', /free-router analyze/);
  assert.doesNotMatch(rRead.reason || '', /call_mcp_tool/);

  const newFile = path.join(tmpDir, 'swarm_new.js');
  const rWrite = handleWriteGuard({
    conversationId: cidSwarm,
    cwd: tmpDir,
    toolCall: { name: 'write_file', args: { Path: newFile, Content: makeLines(90) } },
  });
  assert.equal(rWrite.decision, 'deny');
  assert.match(rWrite.reason || '', /free-router draft/);
  assert.doesNotMatch(rWrite.reason || '', /call_mcp_tool/);

  const ef1 = path.join(tmpDir, 'swarm_e1.js');
  const ef2 = path.join(tmpDir, 'swarm_e2.js');
  const ef3 = path.join(tmpDir, 'swarm_e3.js');
  writeFile(ef1, 80);
  writeFile(ef2, 80);
  writeFile(ef3, 80);
  assert.equal(
    handleEditGuard({ conversationId: cidSwarm, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: ef1, Target: 'a', Replacement: makeLines(60) } } }).decision,
    'allow'
  );
  assert.equal(
    handleEditGuard({ conversationId: cidSwarm, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: ef2, Target: 'a', Replacement: makeLines(60) } } }).decision,
    'allow'
  );
  const rEdit = handleEditGuard({
    conversationId: cidSwarm,
    cwd: tmpDir,
    toolCall: { name: 'edit_file', args: { Path: ef3, Target: 'a', Replacement: makeLines(60) } },
  });
  assert.equal(rEdit.decision, 'deny');
  assert.match(rEdit.reason || '', /free-router agent/);
  assert.doesNotMatch(rEdit.reason || '', /call_mcp_tool/);

  const cgRepo = path.join(tmpDir, 'swarm-cg-repo');
  fs.mkdirSync(path.join(cgRepo, '.codegraph'), { recursive: true });
  fs.writeFileSync(path.join(cgRepo, '.codegraph', 'codegraph.db'), 'sqlite');
  assert.equal(
    handleRunCommandGuard({ conversationId: cidSwarm, cwd: cgRepo, toolCall: { name: 'run_command', args: { CommandLine: 'rg foo .' } } }).decision,
    'allow'
  );
  const rCg = handleRunCommandGuard({
    conversationId: cidSwarm,
    cwd: cgRepo,
    toolCall: { name: 'run_command', args: { CommandLine: 'rg bar .' } },
  });
  assert.equal(rCg.decision, 'deny');
  assert.match(rCg.reason || '', /codegraph explore/);
  assert.doesNotMatch(rCg.reason || '', /call_mcp_tool/);

  const cidSub = convId();
  handlePreInvocationGuard({ conversationId: cidSub, transcriptPath: subTp });
  const rSub = handleReadGuard({
    conversationId: cidSub,
    cwd: tmpDir,
    toolCall: { name: 'read_file', args: { Path: bigFile } },
  });
  assert.equal(rSub.decision, 'deny');
  assert.match(rSub.reason || '', /call_mcp_tool/);
});

test('PostToolUse credits CLI draft/agent/codegraph and unwraps rtk prefix', () => {
  const fA = path.join(tmpDir, 'rtk_analyze.js');
  writeFile(fA, 220);
  const cliA = extractVerifiedCliToolUsage(`rtk free-router analyze -i "find line numbers for auth" ${fA}`, tmpDir);
  assert.ok(cliA.analyzePaths.includes(fs.realpathSync(fA)));
  assert.equal(extractVerifiedCliToolUsage('rtk codegraph explore "handleSwarmGuard"', tmpDir).usedCodegraph, true);

  const cid = convId();
  const draftOut = path.join(tmpDir, 'rtk_draft_out.js');
  handlePostToolUse({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `rtk ~/.local/bin/free-router draft -o ${draftOut} -i "generate complete unit tests for auth flow"` } },
    toolResponse: { exitCode: 0 },
  });
  assert.equal(
    handleWriteGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'write_file', args: { Path: draftOut, Content: makeLines(100) } } }).decision,
    'allow'
  );

  handlePostToolUse({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `rtk ~/.local/bin/free-router agent -w ${tmpDir} -T "refactor files"` } },
    toolResponse: { exitCode: 0 },
  });
  for (const name of ['post_e1.js', 'post_e2.js', 'post_e3.js']) {
    const p = path.join(tmpDir, name);
    writeFile(p, 80);
    assert.equal(
      handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: p, Target: 'a', Replacement: makeLines(60) } } }).decision,
      'allow'
    );
  }

  const cgRepo = path.join(tmpDir, 'post-cg-repo');
  fs.mkdirSync(path.join(cgRepo, '.codegraph'), { recursive: true });
  fs.writeFileSync(path.join(cgRepo, '.codegraph', 'codegraph.db'), 'sqlite');
  handlePostToolUse({
    conversationId: cid,
    cwd: cgRepo,
    toolCall: { name: 'run_command', args: { CommandLine: 'rtk codegraph explore "handleReadGuard"' } },
    toolResponse: { exitCode: 0 },
  });
  assert.equal(
    handleRunCommandGuard({ conversationId: cid, cwd: cgRepo, toolCall: { name: 'run_command', args: { CommandLine: 'rg one .' } } }).decision,
    'allow'
  );
  assert.equal(
    handleRunCommandGuard({ conversationId: cid, cwd: cgRepo, toolCall: { name: 'run_command', args: { CommandLine: 'rg two .' } } }).decision,
    'allow'
  );
});

test('handleSwarmGuard enforces n/tasks Neon cap and guards unprompted coordinator self-downgrade', () => {
  const cid = convId();
  const rN3 = handleSwarmGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'add', name: 'worker', model: 'gemini-4-neon-low', n: 3, brief: 'Work' } },
  });
  assert.equal(rN3.decision, 'deny');
  assert.match(rN3.reason || '', /caps Neon workers at 2/);

  const rT3 = handleSwarmGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'add', name: 'shard', model: 'gemini-4-neon-low', tasks: ['a', 'b', 'c'], brief: 'Work' } },
  });
  assert.equal(rT3.decision, 'deny');
  assert.match(rT3.reason || '', /caps Neon workers at 2/);

  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'pair', model: 'gemini-4-neon-low', n: 2, brief: 'Work' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'extra', model: 'gemini-4-neon-low', brief: 'Work' } },
    }).decision,
    'deny'
  );

  // Unprompted coordinator self-downgrade blocked on 1st call, allowed on explicit repeat
  const rSelf1 = handleSwarmGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'model', model: 'gemini-4-neon-high' } },
  });
  assert.equal(rSelf1.decision, 'deny');
  assert.match(rSelf1.reason || '', /coordinator self-swap/i);
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'model', model: 'gemini-4-neon-high' } },
    }).decision,
    'allow'
  );

  const rCoord1 = handleSwarmGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'model', name: 'coordinator', model: 'gemini-helium-medium' } },
  });
  assert.equal(rCoord1.decision, 'deny');
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'model', name: 'coordinator', model: 'gemini-helium-medium' } },
    }).decision,
    'allow'
  );
});

test('handleSwarmGuard releases Neon slots on kill and Helium downgrade', () => {
  const cid = `neon-lifecycle-${Date.now()}`;
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'author-a', model: 'gemini-4-neon-low', brief: 'Work' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'author-b', model: 'gemini-4-neon-medium', brief: 'Work' } },
    }).decision,
    'allow'
  );
  // 3rd Neon worker blocked while both active
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'verifier', model: 'gemini-4-neon-low', brief: 'Verify' } },
    }).decision,
    'deny'
  );
  // Killing author-a frees a Neon slot
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'kill', name: 'author-a' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'verifier', model: 'gemini-4-neon-low', brief: 'Verify' } },
    }).decision,
    'allow'
  );
  // Downgrading author-b to Helium frees a slot for another Neon worker
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'model', name: 'author-b', model: 'gemini-helium-medium' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'reviewer', model: 'gemini-4-neon-low', brief: 'Review' } },
    }).decision,
    'allow'
  );
});

test('PreInvocation 170K hint distinguishes standalone MCP vs swarm worker CLI', () => {
  const mkTranscript = (name) => {
    const p = path.join(tmpDir, `${name}-${Date.now()}.jsonl`);
    fs.writeFileSync(p, JSON.stringify({ type: 'PLANNER_RESPONSE', input_tokens: 175000, cache_read_tokens: 0 }) + '\n');
    return p;
  };
  const standalone = handlePreInvocationGuard({
    conversationId: `ctx170-standalone-${Date.now()}`,
    transcriptPath: mkTranscript('standalone'),
    lastUserInput: 'continue',
  });
  const sMsg = standalone?.injectSteps?.[0]?.systemMessage?.systemMessage || '';
  assert.match(sMsg, /free_analyze_files/);

  const worker = handlePreInvocationGuard({
    conversationId: `ctx170-worker-${Date.now()}`,
    transcriptPath: mkTranscript('worker'),
    isSwarmWorker: true,
    lastUserInput: 'continue',
  });
  const wMsg = worker?.injectSteps?.[0]?.systemMessage?.systemMessage || '';
  assert.match(wMsg, /free-router analyze/);
});

test('single-file 120L read cap stays unchanged for targeted source reads', () => {
  const f = path.join(tmpDir, 'cap120_source.js');
  writeFile(f, 200);
  const cid = convId();
  assert.equal(
    handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 120 } } }).decision,
    'allow'
  );
  assert.equal(
    handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: f, StartLine: 1, EndLine: 121 } } }).decision,
    'deny'
  );
});

test('3 consecutive read_file calls across >=2 files nudge free_analyze_files and reset after analyze/edit', () => {
  const files = ['streak_a.js', 'streak_b.js', 'streak_c.js', 'streak_d.js'].map((n) => {
    const p = path.join(tmpDir, n);
    writeFile(p, 40);
    return p;
  });
  const cid = convId();
  assert.equal(handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[0] } } }).decision, 'allow');
  assert.equal(handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[1] } } }).decision, 'allow');
  const third = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[2] } } });
  assert.equal(third.decision, 'deny');
  assert.match(third.reason || '', /free_analyze_files/);
  assert.match(third.reason || '', /consecutive file reads/);

  const repeat = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[2] } } });
  assert.equal(repeat.decision, 'allow', '1-repeat override should allow a surgical verification read');

  const cid2 = convId();
  assert.equal(handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[0] } } }).decision, 'allow');
  assert.equal(handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[1] } } }).decision, 'allow');
  assert.equal(
    handleMcpToolTracker({
      conversationId: cid2,
      cwd: tmpDir,
      toolCall: {
        name: 'call_mcp_tool',
        args: {
          ServerName: 'free-router',
          ToolName: 'free_analyze_files',
          Arguments: JSON.stringify({ paths: [files[0], files[1], files[2]], instruction: 'summarize the three modules with line numbers' }),
        },
      },
    }).decision,
    'allow'
  );
  assert.equal(handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[2] } } }).decision, 'allow');
  assert.equal(handleReadGuard({ conversationId: cid2, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[3] } } }).decision, 'allow');

  const cid3 = convId();
  assert.equal(handleReadGuard({ conversationId: cid3, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[0] } } }).decision, 'allow');
  assert.equal(handleReadGuard({ conversationId: cid3, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[1] } } }).decision, 'allow');
  writeFile(files[0], 40);
  assert.equal(
    handleEditGuard({ conversationId: cid3, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: files[0], Edits: [{ Target: 'line 1', Replacement: 'line 1 edited' }] } } }).decision,
    'allow'
  );
  assert.equal(handleReadGuard({ conversationId: cid3, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[2] } } }).decision, 'allow');
});

test('narrow surgical slices and same-file repeats do not trigger consecutive-read streak', () => {
  const fa = path.join(tmpDir, 'surg_streak_a.js');
  const fb = path.join(tmpDir, 'surg_streak_b.js');
  const fc = path.join(tmpDir, 'surg_streak_c.js');
  writeFile(fa, 80);
  writeFile(fb, 80);
  writeFile(fc, 80);
  const cid = convId();
  for (const fp of [fa, fb, fc]) {
    assert.equal(
      handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: fp, StartLine: 1, EndLine: 40 } } }).decision,
      'allow'
    );
  }

  const same = path.join(tmpDir, 'same_file_streak.js');
  writeFile(same, 50);
  const cidSame = convId();
  for (let i = 0; i < 4; i++) {
    assert.equal(
      handleReadGuard({ conversationId: cidSame, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: same } } }).decision,
      'allow'
    );
  }
});

test('large .log files over 120L are steered to free_analyze_files while small logs and slices stay allowed', () => {
  const bigLog = path.join(tmpDir, 'pytest.log');
  const smallLog = path.join(tmpDir, 'tiny.log');
  writeFile(bigLog, 180);
  writeFile(smallLog, 40);
  const cid = convId();
  const whole = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: bigLog } } });
  assert.equal(whole.decision, 'deny');
  assert.match(whole.reason || '', /free_analyze_files/);
  assert.equal(
    handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: bigLog, StartLine: 1, EndLine: 50 } } }).decision,
    'allow'
  );
  assert.equal(
    handleReadGuard({ conversationId: convId(), cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: smallLog } } }).decision,
    'allow'
  );
  const shell = handleRunCommandGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `cat ${bigLog}` } },
  });
  assert.equal(shell.decision, 'deny');
});

test('test-file edits over 45L nudge free_write_draft; small test edits and 1-repeat stay allowed', () => {
  const testFile = path.join(tmpDir, 'pkg.test.js');
  writeFile(testFile, 80);
  const cid = convId();
  assert.equal(
    handleEditGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: testFile, Edits: [{ Target: 'line 1', Replacement: makeLines(20) }] } },
    }).decision,
    'allow'
  );
  const big = handleEditGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'edit_file', args: { Path: testFile, Edits: [{ Target: 'line 2', Replacement: makeLines(50) }] } },
  });
  assert.equal(big.decision, 'deny');
  assert.match(big.reason || '', /free_write_draft/);
  assert.equal(
    handleEditGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: testFile, Edits: [{ Target: 'line 2', Replacement: makeLines(50) }] } },
    }).decision,
    'allow'
  );

  const cid2 = convId();
  handleMcpToolTracker({
    conversationId: cid2,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_write_draft',
        Arguments: JSON.stringify({ output_path: testFile, instruction: 'rewrite the unit tests for pkg module' }),
      },
    },
  });
  assert.equal(
    handleEditGuard({
      conversationId: cid2,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: testFile, Edits: [{ Target: 'line 2', Replacement: makeLines(50) }] } },
    }).decision,
    'allow'
  );
});

test('consecutive-read 1-repeat override keys exact read range not file path only', () => {
  const files = ['override_a.js', 'override_b.js', 'override_c.js'].map((n) => {
    const p = path.join(tmpDir, n);
    writeFile(p, 80);
    return p;
  });
  const cid = convId();
  assert.equal(handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[0] } } }).decision, 'allow');
  assert.equal(handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[1] } } }).decision, 'allow');
  const thirdFull = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[2] } } });
  assert.equal(thirdFull.decision, 'deny');
  assert.match(thirdFull.reason || '', /consecutive file reads/);
  const differentSlice = handleReadGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'read_file', args: { Path: files[2], StartLine: 11, EndLine: 80 } },
  });
  assert.equal(differentSlice.decision, 'deny', 'different wide slice must not consume whole-file override');
  const repeatFull = handleReadGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'read_file', args: { Path: files[2] } } });
  assert.equal(repeatFull.decision, 'allow', 'exact repeat of denied whole-file read overrides once');
});

test('test-file edit 1-repeat override keys exact edit payload not file path only', () => {
  const testFile = path.join(tmpDir, 'override.test.js');
  writeFile(testFile, 80);
  const cid = convId();
  const editA = { Path: testFile, Edits: [{ Target: 'line 1', Replacement: makeLines(50) }] };
  const editB = { Path: testFile, Edits: [{ Target: 'line 2', Replacement: makeLines(50) }] };
  const denied = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: editA } });
  assert.equal(denied.decision, 'deny');
  assert.match(denied.reason || '', /free_write_draft/);
  const otherEdit = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: editB } });
  assert.equal(otherEdit.decision, 'deny', 'different 50L replacement must stay denied');
  const repeat = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: editA } });
  assert.equal(repeat.decision, 'allow', 'exact repeat of denied edit overrides once');
});

test('rule-guard-shell: backtick secret boundary, chain/pipe backticks, read_text, write-bypass & multi-heredoc', async () => {
  const shellMod = await import('../antigravity/hooks/rule-guard-shell.mjs');
  assert.ok(shellMod.checkSecretCommand('echo `cat ~/.ssh/id_rsa`', tmpDir), 'backtick secret read blocked');
  assert.deepEqual(shellMod.splitShellChains('echo `a; b` && echo ok'), ['echo `a; b`', 'echo ok']);
  assert.deepEqual(shellMod.splitShellPipes('echo `a | b` | cat'), ['echo `a | b`', 'cat']);

  const bigPy = path.join(tmpDir, 'big_read_text.txt');
  writeFile(bigPy, 200);
  const reads = shellMod.inspectShellReadBypass(`python3 -c "from pathlib import Path; print(Path('${bigPy}').read_text())"`, tmpDir);
  assert.ok(reads.some((r) => r.resolved === fs.realpathSync(bigPy)), 'read_text detected');

  const writeOut = path.join(tmpDir, 'target_out.txt');
  const scriptWrites = shellMod.inspectShellWriteBypass(
    `python3 -c "mode='utf-8'; open('${writeOut}', 'w').write('x\\n'*50)"`,
    tmpDir
  );
  assert.equal(scriptWrites[0]?.resolved, path.resolve(writeOut));

  for (const [cmd, expected] of [
    [`dd if=/dev/zero of=${writeOut} bs=1 count=1`, writeOut],
    [`echo hi | tee -a ${writeOut}`, writeOut],
    [`cp ${bigPy} ${writeOut}`, writeOut],
    [`curl -s -o ${writeOut} https://example.com`, writeOut],
    [`wget -q -O ${writeOut} https://example.com`, writeOut],
  ]) {
    const w = shellMod.inspectShellWriteBypass(cmd, tmpDir);
    assert.ok(w.some((e) => e.resolved === path.resolve(expected)), `write bypass detected for: ${cmd}`);
  }

  const hd = shellMod.extractHeredocs('cat <<EOF1 > a.txt; cat <<EOF2 > b.txt\nhello\nEOF1\nworld\nEOF2\n');
  assert.equal(hd.blocks.length, 2);
  assert.equal(hd.blocks[0].body, 'hello');
  assert.equal(hd.blocks[1].body, 'world');
});

test('rule-guard: handlePreInvocationGuard caches transcript context by (path, size, mtimeMs)', () => {
  const tr = path.join(tmpDir, 'ctx_cache_transcript.jsonl');
  fs.writeFileSync(tr, JSON.stringify({ input_tokens: 175000, cache_read_tokens: 0 }) + '\n', 'utf8');
  const cid = convId();
  const r1 = handlePreInvocationGuard({ conversationId: cid, transcriptPath: tr, cwd: tmpDir });
  assert.match(JSON.stringify(r1), /175/);
  const r2 = handlePreInvocationGuard({ conversationId: cid, transcriptPath: tr, cwd: tmpDir });
  assert.deepEqual(r2, {}, 'unchanged transcript hits cache without re-emitting same bucket');
  fs.appendFileSync(tr, JSON.stringify({ input_tokens: 205000, cache_read_tokens: 0 }) + '\n', 'utf8');
  const r3 = handlePreInvocationGuard({ conversationId: cid, transcriptPath: tr, cwd: tmpDir });
  assert.match(JSON.stringify(r3), /205/);
});

test('fast-syntax-check: JSON/JS/bash syntax checks, file_path fallback, and malformed stdin fail-open', async () => {
  const { execFileSync } = await import('node:child_process');
  const hookPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../antigravity/hooks/fast-syntax-check.mjs');
  const runHook = (stdinStr) => {
    const res = execFileSync(process.execPath, [hookPath], { input: stdinStr, encoding: 'utf8' });
    return JSON.parse(res);
  };
  assert.deepEqual(runHook('{bad json'), {});

  const badJson = path.join(tmpDir, 'bad.json');
  fs.writeFileSync(badJson, '{"a": }', 'utf8');
  assert.match(runHook(JSON.stringify({ toolCall: { args: { file_path: badJson } } })).overwriteResult || '', /fast syntax check failed/);

  const goodJson = path.join(tmpDir, 'good.json');
  fs.writeFileSync(goodJson, '{"a": 1}', 'utf8');
  assert.deepEqual(runHook(JSON.stringify({ toolCall: { args: { file_path: goodJson } } })), {});

  const badJs = path.join(tmpDir, 'bad.mjs');
  fs.writeFileSync(badJs, 'function ( {', 'utf8');
  assert.match(runHook(JSON.stringify({ toolCall: { args: { Path: badJs } } })).overwriteResult || '', /fast syntax check failed/);

  const badSh = path.join(tmpDir, 'bad.sh');
  fs.writeFileSync(badSh, 'if true; then\n', 'utf8');
  assert.match(runHook(JSON.stringify({ toolCall: { args: { Path: badSh } } })).overwriteResult || '', /fast syntax check failed/);
});

test('tiny manifest/config reads (<=35L and <=1536B) do not trigger consecutive-read streak', () => {
  const manifests = ['plugins.json', 'mcp_config.json', 'plugin.json', 'settings.json'].map((name) => {
    const fp = path.join(tmpDir, name);
    fs.writeFileSync(fp, '{\n  "ok": true,\n  "name": "' + name + '"\n}\n', 'utf8');
    return fp;
  });
  const cid = convId();
  for (const fp of manifests) {
    assert.equal(
      handleReadGuard({
        conversationId: cid,
        cwd: tmpDir,
        toolCall: { name: 'read_file', args: { Path: fp } },
      }).decision,
      'allow',
      `tiny manifest ${path.basename(fp)} must stay allowed`
    );
  }
});

test('fast-syntax-check skips JSONC files (tsconfig/jsconfig/.vscode) but validates normal JSON', () => {
  const syntaxHook = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../antigravity/hooks/fast-syntax-check.mjs');
  const runSyntax = (filePath) => {
    const r = spawnSync(process.execPath, [syntaxHook], {
      input: JSON.stringify({ toolCall: { args: { Path: filePath } } }),
      encoding: 'utf8',
    });
    assert.equal(r.status, 0);
    return JSON.parse(r.stdout || '{}');
  };

  const tsconfig = path.join(tmpDir, 'tsconfig.json');
  fs.writeFileSync(tsconfig, '{\n  // JSONC comment\n  "compilerOptions": { "strict": true, }\n}\n', 'utf8');
  assert.deepEqual(runSyntax(tsconfig), {});

  const tsconfigApp = path.join(tmpDir, 'tsconfig.app.json');
  fs.writeFileSync(tsconfigApp, '{\n  /* comment */\n  "include": ["src"]\n}\n', 'utf8');
  assert.deepEqual(runSyntax(tsconfigApp), {});

  const vscodeDir = path.join(tmpDir, '.vscode');
  fs.mkdirSync(vscodeDir, { recursive: true });
  const vscodeSettings = path.join(vscodeDir, 'settings.json');
  fs.writeFileSync(vscodeSettings, '{\n  // vscode setting\n  "editor.tabSize": 2,\n}\n', 'utf8');
  assert.deepEqual(runSyntax(vscodeSettings), {});

  const badJson = path.join(tmpDir, 'broken.json');
  fs.writeFileSync(badJson, '{ // not jsonc\n  "a": 1\n}\n', 'utf8');
  assert.match(runSyntax(badJson).overwriteResult || '', /fast syntax check failed/);
});

test('STATE_DIR TTL pruning unlinks stale *.json (>7d) and orphaned *.lock (>LOCK_STALE_MS)', () => {
  const isoTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rg-prune-tmp-'));
  const stateDir = path.join(isoTmp, `agy-rule-guard-${process.getuid?.() ?? 'user'}`);
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const staleJson = path.join(stateDir, 'stale.json');
  const freshJson = path.join(stateDir, 'fresh.json');
  const staleLock = path.join(stateDir, 'orphan.json.lock');
  fs.writeFileSync(staleJson, '{}');
  fs.writeFileSync(freshJson, '{}');
  fs.writeFileSync(staleLock, '999999:0:dead');
  const eightDaysAgo = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);
  const oneMinAgo = new Date(Date.now() - 60_000);
  fs.utimesSync(staleJson, eightDaysAgo, eightDaysAgo);
  fs.utimesSync(staleLock, oneMinAgo, oneMinAgo);

  const probe = path.join(tmpDir, 'prune_probe.js');
  fs.writeFileSync(probe, 'export const ok = true;\n');
  const hookPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../antigravity/hooks/rule-guard.mjs');
  try {
    const childEnv = { ...process.env, TMPDIR: isoTmp, RULE_GUARD_TELEMETRY_DISABLE: '1' };
    delete childEnv.RULE_GUARD_STATE_DIR;
    const r = spawnSync(process.execPath, [hookPath, 'PreToolUse'], {
      input: JSON.stringify({
        conversationId: 'prune-test-conv',
        cwd: tmpDir,
        toolCall: { name: 'read_file', args: { Path: probe } },
      }),
      env: childEnv,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0);
    assert.equal(fs.existsSync(staleJson), false, 'stale >7d json should be pruned');
    assert.equal(fs.existsSync(staleLock), false, 'orphaned >LOCK_STALE_MS lock should be pruned');
    assert.equal(fs.existsSync(freshJson), true, 'fresh json should be preserved');
    assert.equal(fs.existsSync(path.join(stateDir, '.last-prune')), true, '.last-prune stamp should be written');
  } finally {
    fs.rmSync(isoTmp, { recursive: true, force: true });
  }
});
