import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLAUDE = path.join(ROOT, 'claude-code/hooks/claude-guard.mjs');
const CODEX = path.join(ROOT, 'codex/hooks/codex-guard.mjs');
const CORE = path.join(ROOT, 'shared/hooks-lib/guard-core.mjs');

let tmpRoot;
let stateDir;
let binDir;
let fakeRtk;

function setup() {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'guardtest-'));
  stateDir = path.join(tmpRoot, 'state');
  binDir = path.join(tmpRoot, 'bin');
  fs.mkdirSync(stateDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fakeRtk = path.join(binDir, 'rtk');
  const script = `#!/usr/bin/env node
const fs = require('node:fs');
let raw='';
process.stdin.on('data',d=>raw+=d);
process.stdin.on('end',()=>{
  let p={};
  try{p=JSON.parse(raw);}catch{}
  const cmd = p?.tool_input?.command ?? p?.tool_input?.cmd ?? '';
  const args = process.argv.slice(2);
  if (args.includes('hook') && args.includes('claude')) {
    if (cmd.includes('bg-build cargo test -j4') || cmd.includes('cargo test -j12')) {
      process.stdout.write(JSON.stringify({hookSpecificOutput:{hookEventName:'PreToolUse',permissionDecision:'allow',updatedInput:{command:'bg-build rtk cargo test -j4'},permissionDecisionReason:'RTK auto-rewrite'}}));
    } else {
      process.stdout.write(JSON.stringify({hookSpecificOutput:{hookEventName:'PreToolUse',permissionDecision:'allow',updatedInput:{command:cmd},permissionDecisionReason:'RTK auto-rewrite'}}));
    }
    process.exit(0); return;
  }
  if (args.includes('hook') && args.includes('codex')) {
    process.stdout.write(JSON.stringify({hookSpecificOutput:{hookEventName:'PreToolUse',permissionDecision:'allow',updatedInput:{command: cmd.includes('cargo test') ? 'bg-build rtk cargo test -j4' : cmd}}}));
    process.exit(0); return;
  }
  process.stdout.write('{}');
  process.exit(0);
});
`;
  fs.writeFileSync(fakeRtk, script);
  fs.chmodSync(fakeRtk, 0o755);
  process.env.AI_CONFIG_GUARD_STATE_DIR = stateDir;
  process.env.HOME = tmpRoot;
  // create home live dirs for circuit breaker
  fs.mkdirSync(path.join(tmpRoot, '.claude', 'hooks'), { recursive: true });
  fs.mkdirSync(path.join(tmpRoot, '.codex', 'hooks'), { recursive: true });
  fs.mkdirSync(path.join(tmpRoot, '.codex', 'rules'), { recursive: true });
  fs.mkdirSync(path.join(tmpRoot, '.local', 'share', 'ai-config', 'hooks-lib'), { recursive: true });
  fs.mkdirSync(path.join(tmpRoot, '.gemini', 'config', 'hooks'), { recursive: true });
}
setup();

const core = await import(pathToFileURL(CORE).href);
const { handleHook: claudeHandle } = await import(pathToFileURL(CLAUDE).href);
const { handleHook: codexHandle } = await import(pathToFileURL(CODEX).href);

function runCLI(file, event, payload) {
  const r = spawnSync(process.execPath, [file, event], { input: JSON.stringify(payload), encoding: 'utf8', env: { ...process.env, AI_CONFIG_GUARD_STATE_DIR: stateDir, HOME: tmpRoot } });
  return r;
}

test.after(() => {
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  delete process.env.AI_CONFIG_GUARD_STATE_DIR;
});

// 1 secret paths
test('secret paths blocked, templates allowed', () => {
  const paths = ['.env', 'free-router.env', '.claude/.credentials.json', '.codex/auth.json', '.local/share/opencode/auth.json', '.ssh/id_ed25519', '.env.bak'];
  for (const p of paths) {
    const full = path.join(tmpRoot, p.replace(/^\.claude/, '.claude').replace(/^\.codex/, '.codex'));
    // use home-relative via isProtectedSecretPath with home
    const r = core.isProtectedSecretPath(p.startsWith('/') ? p : path.join(tmpRoot, p), tmpRoot);
    // fallback: check basename logic by passing home-joined
  }
  // simpler: call with home paths
  const home = tmpRoot;
  const secretList = [
    path.join(home, '.env'),
    path.join(home, 'free-router.env'),
    path.join(home, '.claude/.credentials.json'),
    path.join(home, '.codex/auth.json'),
    path.join(home, '.local/share/opencode/auth.json'),
    path.join(home, '.ssh/id_ed25519'),
    path.join(home, '.env.bak'),
  ];
  for (const p of secretList) assert.ok(core.isProtectedSecretPath(p, tmpRoot), p);
  const templates = ['.env.example', 'free-router.env.template', 'opencode.json.template'];
  // templates under cwd
  const td = path.join(tmpRoot, 'proj'); fs.mkdirSync(td, { recursive: true });
  for (const t of ['.env.example', 'free-router.env.template']) {
    fs.writeFileSync(path.join(td, t), 'x');
  }
  assert.equal(core.isProtectedSecretPath(path.join(td, '.env.example'), td), null);
  assert.equal(core.isProtectedSecretPath(path.join(td, 'free-router.env.template'), td), null);
});

// 2 secret shell commands on both
test('secret shell commands blocked both', async () => {
  for (const cmd of ['cat .env', 'cat ~/.claude/.credentials.json', 'cat ~/.codex/auth.json', 'printenv']) {
    const c = await claudeHandle('PreToolUse', { tool_name: 'Bash', tool_input: { command: cmd }, cwd: tmpRoot, session_id: 's' }, { rtkBin: fakeRtk });
    assert.equal(c.exitCode, 0);
    assert.equal(c.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    const x = await codexHandle('PreToolUse', { tool_name: 'shell', tool_input: { command: cmd }, cwd: tmpRoot, session_id: 's' }, { rtkBin: fakeRtk });
    assert.equal(x.exitCode, 2);
    assert.equal(x.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    assert.ok(x.stderr);
  }
});

// 3 destructive
test('destructive blocked both', async () => {
  for (const cmd of ['rm -rf /', 'rm -rf ~', 'git reset --hard', 'git clean -fdx', 'rg foo /']) {
    const c = await claudeHandle('PreToolUse', { tool_name: 'Bash', tool_input: { command: cmd }, cwd: tmpRoot, session_id: 's2' }, { rtkBin: fakeRtk });
    assert.equal(c.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    const x = await codexHandle('PreToolUse', { tool_name: 'shell', tool_input: { command: cmd }, cwd: tmpRoot, session_id: 's2' }, { rtkBin: fakeRtk });
    assert.equal(x.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
  }
});

// 4 force push ask
test('force push ask both', async () => {
  for (const cmd of ['git push --force', 'git push -f', 'git push --force-with-lease']) {
    const c = await claudeHandle('PreToolUse', { tool_name: 'Bash', tool_input: { command: cmd }, cwd: tmpRoot, session_id: 's3' }, { rtkBin: fakeRtk });
    assert.equal(c.stdoutObj.hookSpecificOutput.permissionDecision, 'ask');
    const x = await codexHandle('PreToolUse', { tool_name: 'shell', tool_input: { command: cmd }, cwd: tmpRoot, session_id: 's3' }, { rtkBin: fakeRtk });
    assert.equal(x.stdoutObj.hookSpecificOutput.permissionDecision, 'ask');
  }
});

// 5 circuit breaker paths ask on edits
test('circuit breaker paths ask', async () => {
  const cbPaths = [
    path.join(tmpRoot, '.claude/hooks/claude-guard.mjs'),
    path.join(tmpRoot, '.claude/settings.json'),
    path.join(tmpRoot, '.codex/hooks/codex-guard.mjs'),
    path.join(tmpRoot, '.codex/hooks.json'),
    path.join(tmpRoot, '.codex/rules/ai-config.rules'),
    path.join(tmpRoot, '.local/share/ai-config/hooks-lib/guard-core.mjs'),
    path.join(tmpRoot, '.gemini/config/hooks/rule-guard.mjs'),
  ];
  for (const p of cbPaths) {
    // claude Edit
    const c = await claudeHandle('PreToolUse', { tool_name: 'Edit', tool_input: { file_path: p }, cwd: tmpRoot, session_id: 's4' }, { rtkBin: fakeRtk });
    assert.equal(c.stdoutObj.hookSpecificOutput.permissionDecision, 'ask', p);
    // codex Edit
    const x = await codexHandle('PreToolUse', { tool_name: 'edit_file', tool_input: { file_path: p }, cwd: tmpRoot, session_id: 's4' }, { rtkBin: fakeRtk });
    assert.equal(x.stdoutObj.hookSpecificOutput.permissionDecision, 'ask', p);
    // codex apply_patch
    const patch = `*** Update File: ${p}\n@@\n-x\n+y\n`;
    const xp = await codexHandle('PreToolUse', { tool_name: 'apply_patch', tool_input: { patch }, cwd: tmpRoot, session_id: 's4' }, { rtkBin: fakeRtk });
    assert.equal(xp.stdoutObj.hookSpecificOutput.permissionDecision, 'ask', p);
  }
});

// 6 build/bench rewriting
test('build bench rewriting', () => {
  const bgBuild = path.join(binDir, 'bg-build');
  const benchRun = path.join(binDir, 'bench-run');
  fs.writeFileSync(bgBuild, '#!/bin/sh\n'); fs.chmodSync(bgBuild, 0o755);
  fs.writeFileSync(benchRun, '#!/bin/sh\n'); fs.chmodSync(benchRun, 0o755);
  const envWithBin = { ...process.env, PATH: binDir + path.delimiter + process.env.PATH };
  let r = core.rewriteBuildOrBenchCommand('cargo test -j12', { bgBuildBin: bgBuild, benchRunBin: benchRun, env: envWithBin });
  assert.equal(r.command, 'bg-build cargo test -j4');
  r = core.rewriteBuildOrBenchCommand('pytest -n 12', { bgBuildBin: bgBuild, benchRunBin: benchRun, env: envWithBin });
  assert.equal(r.command, 'bg-build pytest -n 4');
  r = core.rewriteBuildOrBenchCommand('gradle build --max-workers=8', { bgBuildBin: bgBuild, benchRunBin: benchRun, env: envWithBin });
  assert.equal(r.command, 'bg-build gradle build --max-workers=4');
  r = core.rewriteBuildOrBenchCommand('cargo bench', { bgBuildBin: bgBuild, benchRunBin: benchRun, env: envWithBin });
  assert.equal(r.command, 'bench-run cargo bench');
  r = core.rewriteBuildOrBenchCommand('bg-build cargo test -j4', { bgBuildBin: bgBuild, benchRunBin: benchRun, env: envWithBin });
  assert.equal(r.command, 'bg-build cargo test -j4');
  r = core.rewriteBuildOrBenchCommand('bench-run cargo bench', { bgBuildBin: bgBuild, benchRunBin: benchRun, env: envWithBin });
  assert.equal(r.command, 'bench-run cargo bench');
});

// 7 RTK chaining
test('rtk chaining claude', async () => {
  const envWithBin = { ...process.env, PATH: binDir + path.delimiter + process.env.PATH };
  const c = await claudeHandle('PreToolUse', { tool_name: 'Bash', tool_input: { command: 'cargo test -j12' }, cwd: tmpRoot, session_id: 'rtk1' }, { rtkBin: fakeRtk, bgBuildBin: path.join(binDir, 'bg-build'), benchRunBin: path.join(binDir, 'bench-run'), env: envWithBin });
  assert.equal(c.stdoutObj.hookSpecificOutput.updatedInput.command, 'bg-build rtk cargo test -j4');
});
test('rtk chaining codex', async () => {
  const envWithBin = { ...process.env, PATH: binDir + path.delimiter + process.env.PATH };
  const x = await codexHandle('PreToolUse', { tool_name: 'shell', tool_input: { command: 'cargo test -j12' }, cwd: tmpRoot, session_id: 'rtk2' }, { rtkBin: fakeRtk, bgBuildBin: path.join(binDir, 'bg-build'), benchRunBin: path.join(binDir, 'bench-run'), env: envWithBin });
  assert.equal(x.stdoutObj.hookSpecificOutput.updatedInput.command, 'bg-build rtk cargo test -j4');
  assert.equal(x.stdoutObj.hookSpecificOutput.permissionDecision, 'allow');
});
test('rtk fail-open', async () => {
  const envWithBin = { ...process.env, PATH: binDir + path.delimiter + process.env.PATH };
  const c = await claudeHandle('PreToolUse', { tool_name: 'Bash', tool_input: { command: 'cargo test -j12' }, cwd: tmpRoot, session_id: 'rtk3' }, { rtkBin: '/nonexistent/rtk', bgBuildBin: path.join(binDir, 'bg-build'), benchRunBin: path.join(binDir, 'bench-run'), env: envWithBin });
  assert.equal(c.stdoutObj.hookSpecificOutput.updatedInput.command, 'bg-build cargo test -j4');
  const envNoRtk = { ...envWithBin, RTK_DISABLED: '1' };
  const c2 = await claudeHandle('PreToolUse', { tool_name: 'Bash', tool_input: { command: 'cargo test -j12' }, cwd: tmpRoot, session_id: 'rtk4' }, { rtkBin: fakeRtk, bgBuildBin: path.join(binDir, 'bg-build'), benchRunBin: path.join(binDir, 'bench-run'), env: envNoRtk });
  assert.equal(c2.stdoutObj.hookSpecificOutput.updatedInput.command, 'bg-build cargo test -j4');
});

// 8 codex apply_patch
test('apply_patch paths', () => {
  const patch = '*** Update File: a.txt\n*** Add File: b.txt\n*** Delete File: c.txt\n*** Move to: d.txt\n';
  const ps = core.extractPatchPaths(patch, tmpRoot);
  assert.equal(ps.length, 4);
});
test('apply_patch deny secret', async () => {
  const patch = '*** Update File: .env\n@@\n-x\n+y\n';
  const x = await codexHandle('PreToolUse', { tool_name: 'apply_patch', tool_input: { patch }, cwd: tmpRoot, session_id: 'ap' }, { rtkBin: fakeRtk });
  assert.equal(x.exitCode, 2);
});
test('apply_patch ask circuit', async () => {
  const p = path.join(tmpRoot, '.codex/hooks/codex-guard.mjs');
  const patch = `*** Update File: ${p}\n@@\n-x\n+y\n`;
  const x = await codexHandle('PreToolUse', { tool_name: 'apply_patch', tool_input: { patch }, cwd: tmpRoot, session_id: 'ap2' }, { rtkBin: fakeRtk });
  assert.equal(x.stdoutObj.hookSpecificOutput.permissionDecision, 'ask');
});
test('apply_patch post syntax', async () => {
  const f = path.join(tmpRoot, 'bad.json');
  fs.writeFileSync(f, '{ bad json');
  const patch = `*** Update File: ${f}\n@@\n-x\n+y\n`;
  const x = await codexHandle('PostToolUse', { tool_name: 'apply_patch', tool_input: { patch }, tool_response: {}, cwd: tmpRoot, session_id: 'ap3' }, { rtkBin: fakeRtk });
  assert.ok(x.stdoutObj.hookSpecificOutput?.additionalContext?.includes('syntax') || x.stdoutObj.hookSpecificOutput?.additionalContext);
});

// 9 loop guards
test('command loop guard both', async () => {
  for (const [handle, tool, sid] of [[claudeHandle, 'Bash', 'cl'], [codexHandle, 'shell', 'cx']]) {
    const cmd = 'echo hi';
    await handle('PostToolUse', { tool_name: tool, tool_input: { command: cmd }, tool_response: { exitCode: 1 }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    await handle('PostToolUse', { tool_name: tool, tool_input: { command: cmd }, tool_response: { exitCode: 1 }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    const r = await handle('PreToolUse', { tool_name: tool, tool_input: { command: cmd }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
  }
});
test('edit loop guard both + reset', async () => {
  const f = path.join(tmpRoot, 'editme.txt');
  fs.writeFileSync(f, 'x');
  for (const [handle, tool, sid] of [[claudeHandle, 'Edit', 'cle'], [codexHandle, 'edit_file', 'cxe']]) {
    await handle('PostToolUse', { tool_name: tool, tool_input: { file_path: f }, tool_response: { is_error: true }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    await handle('PostToolUse', { tool_name: tool, tool_input: { file_path: f }, tool_response: { is_error: true }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    const r = await handle('PreToolUse', { tool_name: tool, tool_input: { file_path: f }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    assert.equal(r.stdoutObj.hookSpecificOutput.permissionDecision, 'deny');
    // reset via Read PostToolUse
    await handle('PostToolUse', { tool_name: 'Read', tool_input: { file_path: f }, tool_response: {}, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    const r2 = await handle('PreToolUse', { tool_name: tool, tool_input: { file_path: f }, cwd: tmpRoot, session_id: sid }, { rtkBin: fakeRtk });
    assert.notEqual(r2.stdoutObj.hookSpecificOutput?.permissionDecision, 'deny');
  }
});

// 10 syntax checks
test('syntax checks', () => {
  const validJson = path.join(tmpRoot, 'v.json'); fs.writeFileSync(validJson, '{"a":1}');
  const invalidJson = path.join(tmpRoot, 'i.json'); fs.writeFileSync(invalidJson, '{bad');
  assert.equal(core.checkFileSyntax(validJson), null);
  assert.ok(core.checkFileSyntax(invalidJson));
  const t0 = Date.now(); core.checkFileSyntax(validJson); assert.ok(Date.now() - t0 < 80);
  const py = path.join(tmpRoot, 'v.py'); fs.writeFileSync(py, 'print(1)\n');
  const pybad = path.join(tmpRoot, 'i.py'); fs.writeFileSync(pybad, 'def f(\n');
  assert.equal(core.checkFileSyntax(py), null);
  assert.ok(core.checkFileSyntax(pybad));
  const sh = path.join(tmpRoot, 'v.sh'); fs.writeFileSync(sh, 'echo hi\n');
  const shbad = path.join(tmpRoot, 'i.sh'); fs.writeFileSync(shbad, 'if then\n');
  assert.equal(core.checkFileSyntax(sh), null);
  assert.ok(core.checkFileSyntax(shbad));
  const mjs = path.join(tmpRoot, 'v.mjs'); fs.writeFileSync(mjs, 'export const x = 1;\n');
  const mjsbad = path.join(tmpRoot, 'i.mjs'); fs.writeFileSync(mjsbad, 'export const x = ;\n');
  assert.equal(core.checkFileSyntax(mjs), null);
  assert.ok(core.checkFileSyntax(mjsbad));
  const t1 = Date.now(); core.checkFileSyntax(invalidJson); assert.ok(Date.now() - t1 < 500);
});

// 11 CLI contract
test('cli malformed fail-open', () => {
  const r1 = spawnSync(process.execPath, [CLAUDE, 'PreToolUse'], { input: '{bad', encoding: 'utf8', env: { ...process.env, AI_CONFIG_GUARD_STATE_DIR: stateDir, HOME: tmpRoot } });
  assert.equal(r1.status, 0);
  const r2 = spawnSync(process.execPath, [CODEX, 'PreToolUse'], { input: '{bad', encoding: 'utf8', env: { ...process.env, AI_CONFIG_GUARD_STATE_DIR: stateDir, HOME: tmpRoot } });
  assert.equal(r2.status, 0);
});
test('cli codex secret shell exits 2', () => {
  const payload = { tool_name: 'shell', tool_input: { command: 'cat .env' }, cwd: tmpRoot, session_id: 'cli' };
  const r = spawnSync(process.execPath, [CODEX, 'PreToolUse'], { input: JSON.stringify(payload), encoding: 'utf8', env: { ...process.env, AI_CONFIG_GUARD_STATE_DIR: stateDir, HOME: tmpRoot } });
  assert.equal(r.status, 2);
  assert.ok(r.stderr);
});
test('cli claude secret read exits 0 deny', () => {
  const payload = { tool_name: 'Read', tool_input: { file_path: path.join(tmpRoot, '.env') }, cwd: tmpRoot, session_id: 'cli2' };
  const r = spawnSync(process.execPath, [CLAUDE, 'PreToolUse'], { input: JSON.stringify(payload), encoding: 'utf8', env: { ...process.env, AI_CONFIG_GUARD_STATE_DIR: stateDir, HOME: tmpRoot } });
  assert.equal(r.status, 0);
  const out = JSON.parse(r.stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
});
