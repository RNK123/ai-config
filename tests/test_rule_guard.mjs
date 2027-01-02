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
} from '../guards/antigravity/rule-guard.mjs';
import {
  buildProtectedSecretCmdRe,
  PROTECTED_SECRET_REL_PATHS,
  splitShellChains,
  splitShellPipes,
} from '../guards/antigravity/rule-guard-shell.mjs';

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

// 3. write & edit

test('pre-existing file edit allowed', () => {
  const cid = convId();
  const f = path.join(tmpDir, 'preexisting.txt');
  writeFile(f, 10);
  const r = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: { Path: f, Edits: [{ Replacement: makeLines(201), Target: 'x' }] } } });
  assert.equal(r.decision, 'allow');
});

// 4. shell bypass

// 5. codegraph, build/bench, force-push, swarm/subagent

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

test('Hydrogen xHigh blocked in swarm and subagent while Helium/Hydrogen Low allowed', () => {
  const cid = convId();
  const swDeny = handleSwarmGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'swarm', args: { action: 'add', name: 'worker-h', model: 'Gemini Hydrogen (XHigh)', brief: 'Work' } },
  });
  assert.equal(swDeny.decision, 'deny');
  const subDeny = handleInvokeSubagentGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'invoke_subagent', args: { TypeName: 'general', Model: 'Gemini Hydrogen (XHigh)' } },
  });
  assert.equal(subDeny.decision, 'deny');
  assert.match(subDeny.reason || '', /Hydrogen/i);

  for (const okModel of ['Gemini Helium (Low)', 'Gemini Hydrogen (Low)']) {
    const swOk = handleSwarmGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'swarm', args: { action: 'add', name: 'worker-ok', model: okModel, brief: 'Work' } },
    });
    assert.equal(swOk.decision, 'allow', `${okModel} must be allowed in swarm`);
    const subOk = handleInvokeSubagentGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'invoke_subagent', args: { TypeName: 'general', Model: okModel } },
    });
    assert.equal(subOk.decision, 'allow', `${okModel} must be allowed in invoke_subagent`);
  }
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
  const okSlice = handleEditGuard({
    conversationId: cidStale,
    cwd: tmpDir,
    toolCall: { name: 'edit_file', args: { Path: f, Target: 'a', Replacement: 'b' } },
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
    const blocked = handleEditGuard({
      conversationId: cidLive,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: f, Target: 'a', Replacement: 'b' } },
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

test('single & backgrounding and |& pipes split cleanly without hiding a secret read', () => {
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
    toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} & cat ~/.ssh/id_ed25519` } },
  });
  assert.equal(bg.decision, 'deny');

  const pipeAmp = handleRunCommandGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} |& cat ~/.ssh/id_ed25519` } },
  });
  assert.equal(pipeAmp.decision, 'deny');

  const redirOk = handleRunCommandGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `free-router analyze -i "List functions with line numbers" ${f} 2>&1` } },
  });
  assert.equal(redirOk.decision, 'allow');
});

test('free-router never receives a secret file, not even as context', () => {
  const cid = convId();
  const secret = path.join(home, '.gemini/config/free-router.env');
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

  const rContext = handleMcpToolTracker({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_analyze_files',
        Arguments: JSON.stringify({ output_path: path.join(tmpDir, 'out.txt'), instruction: 'write it', context_paths: [secret] }),
      },
    },
  });
  assert.equal(rContext.decision, 'deny');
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
  assert.ok(checkSecretCommand(`free-router draft -o ${secretBak} -i "write backup secret configuration content"`, tmpDir));
});

test('swarm and self subagent briefs inject complete Tier 0 free-router footer', () => {
  const sw = handleSwarmGuard({ cwd: tmpDir, toolCall: { name: 'swarm', args: { action: 'add', name: 'fixer', model: 'gemini-helium-low', brief: 'Fix module A' } } });
  assert.equal(sw.decision, 'allow');
  assert.match(sw.overwrite?.brief || '', /free-router.*analyze -i.*draft -o.*agent -w.*review --diff-range/);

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
  const r = spawnSync(process.execPath, ['guards/antigravity/fast-syntax-check.mjs'], {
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
  assert.match(sw140.overwrite?.brief || '', /Stay under 200K tokens/);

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

test('rule-guard-shell: backtick secret boundary, chain/pipe backticks, files written by a command & multi-heredoc', async () => {
  const shellMod = await import('../guards/antigravity/rule-guard-shell.mjs');
  assert.ok(shellMod.checkSecretCommand('echo `cat ~/.ssh/id_rsa`', tmpDir), 'backtick secret read blocked');
  assert.deepEqual(shellMod.splitShellChains('echo `a; b` && echo ok'), ['echo `a; b`', 'echo ok']);
  assert.deepEqual(shellMod.splitShellPipes('echo `a | b` | cat'), ['echo `a | b`', 'cat']);

  const bigPy = path.join(tmpDir, 'big_read_text.txt');
  writeFile(bigPy, 200);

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
  const hookPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../guards/antigravity/fast-syntax-check.mjs');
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
  const syntaxHook = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../guards/antigravity/fast-syntax-check.mjs');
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
  const hookPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../guards/antigravity/rule-guard.mjs');
  try {
    const childEnv = { ...process.env, TMPDIR: isoTmp, RULE_GUARD_TELEMETRY_DISABLE: '1' };
    delete childEnv.RULE_GUARD_STATE_DIR;
    const r = spawnSync(process.execPath, [hookPath, 'PreToolUse'], {
      input: JSON.stringify({
        conversationId: 'prune-test-conv',
        cwd: tmpDir,
        toolCall: { name: 'edit_file', args: { Path: probe, Target: 'a', Replacement: 'b' } },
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
