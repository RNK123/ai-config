import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';

import {
  inspectShellLargeDiffBypass,
  countLinesFast,
  getProtectedSecretAbsSet,
  getSshDirAbs,
  getGnupgDirAbs,
  getProtectedSecretCmdRe,
  isProtectedSecretPath,
  PROTECTED_SECRET_REL_PATHS,
} from '../antigravity/hooks/rule-guard-shell.mjs';

import {
  appendTelemetryEvent,
  classifyGuardResult,
  getTelemetryPath,
} from '../antigravity/hooks/rule-guard.mjs';

const HOOKS_DIR = path.resolve(new URL('.', import.meta.url).pathname, '../antigravity/hooks');
const HOOK_PATH = path.join(HOOKS_DIR, 'rule-guard.mjs');
const RULE_GUARD_SRC = fs.readFileSync(HOOK_PATH, 'utf8');

function makeTmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rg-regress-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function stateFileFor(convId) {
  const safe = crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 32);
  return safe;
}

function isolatedEnv(t, extra = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'rg-regress-home-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rg-regress-tmp-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const env = { ...process.env, HOME: home, TMPDIR: tmp, RULE_GUARD_TELEMETRY_DISABLE: '1', ...extra };
  if (!('RULE_GUARD_STATE_DIR' in extra)) delete env.RULE_GUARD_STATE_DIR;
  return { env, tmp, home };
}

function runHook(mode, payload, env) {
  const res = spawnSync(process.execPath, [HOOK_PATH, mode], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env,
    timeout: 15000,
  });
  return res;
}

function stateDirFor(tmp) {
  return path.join(tmp, `agy-rule-guard-${process.getuid?.() ?? 'user'}`);
}

// ---------------------------------------------------------------------------
// H1: inspectShellLargeDiffBypass
// ---------------------------------------------------------------------------

test('H1: unsafe git diff/show flags bypass the measure spy entirely', () => {
  const cmds = [
    'git diff --output=/tmp/x',
    'git diff --output /tmp/x',
    'git diff --ext-diff',
    'git diff --textconv',
    'git diff --no-index a b',
    'git diff -c core.fsmonitor=echo',
    'git diff --exec-path=/tmp',
    'git diff --git-dir=/tmp',
    'git diff --work-tree=/tmp',
    'git diff --config-env=A=B',
    'git diff --paginate',
    'git diff --no-pager',
    'git show --output=/tmp/x',
  ];
  let calls = 0;
  const spy = () => {
    calls += 1;
    return { diffLines: 500, fileCount: 4 };
  };
  for (const cmd of cmds) {
    const out = inspectShellLargeDiffBypass(cmd, os.tmpdir(), { measureGitDiffLines: spy });
    assert.deepEqual(out, [], `expected bypass for: ${cmd}`);
  }
  assert.equal(calls, 0, 'measure spy must not be called for unsafe/compact flags');
});

test('H1: real defaultMeasureGitDiffLines skips --output= before running git', (t) => {
  const dir = makeTmpDir(t);
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'rg@test.local'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'rg'], { cwd: dir });
  const tracked = path.join(dir, 'tracked.txt');
  fs.writeFileSync(tracked, Array.from({ length: 180 }, (_, i) => `base line ${i}`).join('\n') + '\n');
  execFileSync('git', ['add', 'tracked.txt'], { cwd: dir });
  execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
  fs.writeFileSync(
    tracked,
    Array.from({ length: 360 }, (_, i) => `changed line ${i}`).join('\n') + '\n'
  );

  const outFile = path.join(dir, 'diff-out.patch');
  const res = inspectShellLargeDiffBypass(`git diff --output=${outFile}`, dir);
  assert.deepEqual(res, [], '--output= form must short-circuit measurement');
  assert.equal(fs.existsSync(outFile), false, 'git must not have produced the --output file');
});

test('H1: safe git diff still invokes spy and flags >150 lines', () => {
  let calls = 0;
  let seenArgs = null;
  const spy = (repoDir, subcmd, cleanSubArgs) => {
    calls += 1;
    seenArgs = { repoDir, subcmd, cleanSubArgs };
    return { diffLines: 200, fileCount: 2 };
  };
  const out = inspectShellLargeDiffBypass('git diff', os.tmpdir(), { measureGitDiffLines: spy });
  assert.equal(calls, 1);
  assert.equal(seenArgs.subcmd, 'diff');
  assert.equal(out.length, 1);
  assert.equal(out[0].subcmd, 'diff');
  assert.equal(out[0].diffLines, 200);
  assert.equal(out[0].fileCount, 2);
});

test('H1: pathspec containing --output= after "--" is passed through to the spy', () => {
  let seen = null;
  const spy = (_repoDir, subcmd, cleanSubArgs) => {
    seen = { subcmd, cleanSubArgs: [...cleanSubArgs] };
    return { diffLines: 160, fileCount: 1 };
  };
  const out = inspectShellLargeDiffBypass('git diff HEAD -- --output=foo', os.tmpdir(), {
    measureGitDiffLines: spy,
  });
  assert.ok(seen, 'spy should be invoked when the unsafe-looking token follows "--"');
  assert.ok(
    seen.cleanSubArgs.includes('--output=foo'),
    `pathspec must reach the spy unchanged: ${JSON.stringify(seen.cleanSubArgs)}`
  );
  assert.equal(out.length, 1);
  assert.equal(out[0].diffLines, 160);
});

// ---------------------------------------------------------------------------
// H2: lazy secret init
// ---------------------------------------------------------------------------

test('H2: lazy getters cache identical references and expose expected types', () => {
  const setA = getProtectedSecretAbsSet();
  const setB = getProtectedSecretAbsSet();
  assert.ok(setA instanceof Set);
  assert.equal(setA, setB, 'protected secret set must be cached by reference');

  const sshA = getSshDirAbs();
  assert.equal(typeof sshA, 'string');
  assert.ok(sshA.length > 0);
  assert.equal(sshA, getSshDirAbs());

  const gpgA = getGnupgDirAbs();
  assert.equal(typeof gpgA, 'string');
  assert.ok(gpgA.length > 0);
  assert.equal(gpgA, getGnupgDirAbs());

  const reA = getProtectedSecretCmdRe();
  assert.ok(reA instanceof RegExp);
  assert.equal(reA, getProtectedSecretCmdRe(), 'secret command regex must be cached by reference');

  assert.ok(getProtectedSecretAbsSet().has(path.normalize(path.join(os.homedir(), PROTECTED_SECRET_REL_PATHS[0]))));
});

test('H2: isProtectedSecretPath catches secret paths and allows ordinary files', (t) => {
  const dir = makeTmpDir(t);

  const freeRouterEnv = path.join(os.homedir(), '.gemini', 'config', ['free', 'router.env'].join('-'));
  assert.equal(isProtectedSecretPath(freeRouterEnv), true);

  const sshKey = path.join(os.homedir(), '.ssh', 'id_rsa');
  assert.equal(isProtectedSecretPath(sshKey), true);

  const sshKeyTilde = '~/../' + path.join(os.homedir(), '.ssh', 'id_rsa');
  assert.equal(isProtectedSecretPath('~/.ssh/id_rsa'), true);

  const dotenvExample = path.join(dir, '.env.example');
  fs.writeFileSync(dotenvExample, 'KEY=value\n');
  assert.equal(isProtectedSecretPath(dotenvExample, dir), false);

  const normal = path.join(dir, 'notes.md');
  fs.writeFileSync(normal, '# notes\n');
  assert.equal(isProtectedSecretPath(normal, dir), false);
  assert.equal(isProtectedSecretPath(''), false);
  assert.equal(isProtectedSecretPath(undefined), false);
});

test('H2: protected secret command regex matches tilde ssh paths and first protected rel path', () => {
  const re = getProtectedSecretCmdRe();
  assert.ok(
    re.test('cat ~/.ssh/id_ed25519'),
    'regex should match a tilde-prefixed ssh key path'
  );
  const firstRel = PROTECTED_SECRET_REL_PATHS[0];
  assert.ok(
    re.test(`source ~/${firstRel}`),
    `regex should match the first protected rel path (${firstRel})`
  );
  assert.ok(re.test(firstRel), 'relative form at segment start should match');
  assert.ok(re.test(`less /${firstRel}`), 'slash-prefixed relative form should match');
});

// ---------------------------------------------------------------------------
// H3: chunked countLinesFast
// ---------------------------------------------------------------------------

test('H3: countLinesFast edge cases (empty, missing, single line, multi-line)', (t) => {
  const dir = makeTmpDir(t);

  const empty = path.join(dir, 'empty.txt');
  fs.writeFileSync(empty, '');
  assert.equal(countLinesFast(empty), 0);

  assert.equal(countLinesFast(path.join(dir, 'nope.txt')), 0);

  const single = path.join(dir, 'single.txt');
  fs.writeFileSync(single, 'hello');
  assert.equal(countLinesFast(single), 1);

  const singleNl = path.join(dir, 'single-nl.txt');
  fs.writeFileSync(singleNl, 'hello\n');
  assert.equal(countLinesFast(singleNl), 1);

  const multi = path.join(dir, 'multi.txt');
  fs.writeFileSync(multi, 'a\nb\nc\n');
  assert.equal(countLinesFast(multi), 3);

  const multiNoTrail = path.join(dir, 'multi-no-trail.txt');
  fs.writeFileSync(multiNoTrail, 'a\nb\nc');
  assert.equal(countLinesFast(multiNoTrail), 3);
});

test('H3: countLinesFast counts uneven >2MiB lines exactly (no linear extrapolation)', (t) => {
  const dir = makeTmpDir(t);
  const big = path.join(dir, 'uneven.txt');
  // First 2.1 MiB lives in 10 very long lines; tail adds 500 short lines.
  const longLine = 'x'.repeat(210 * 1024) + '\n';
  const shortLines = Array.from({ length: 500 }, (_, i) => `short ${i}\n`).join('');
  fs.writeFileSync(big, longLine.repeat(10) + shortLines);

  const st = fs.statSync(big);
  assert.ok(st.size > 2 * 1024 * 1024, 'fixture must exceed the 2 MiB chunk budget');
  assert.equal(countLinesFast(big), 510);
});

test('H3: countLinesFast maxLines threshold exits early with a partial count', (t) => {
  const dir = makeTmpDir(t);
  const big = path.join(dir, 'uneven-threshold.txt');
  const longLine = 'y'.repeat(210 * 1024) + '\n';
  const shortLines = Array.from({ length: 500 }, (_, i) => `short ${i}\n`).join('');
  fs.writeFileSync(big, longLine.repeat(10) + shortLines);

  const capped = countLinesFast(big, undefined, 20);
  assert.ok(capped > 20, `expected > 20 lines, got ${capped}`);
  assert.ok(capped < 510, `expected early exit below full 510 count, got ${capped}`);
});

// ---------------------------------------------------------------------------
// H4: appendTelemetryEvent
// ---------------------------------------------------------------------------

function withTelemetryEnv(t, vars) {
  const saved = {};
  for (const [k, v] of Object.entries(vars)) {
    saved[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });
}

test('H4: appendTelemetryEvent appends valid JSONL into an existing directory', (t) => {
  const dir = makeTmpDir(t);
  const file = path.join(dir, 'telemetry.jsonl');
  fs.writeFileSync(file, '');
  withTelemetryEnv(t, { RULE_GUARD_TELEMETRY_PATH: file, RULE_GUARD_TELEMETRY_DISABLE: undefined });
  assert.equal(getTelemetryPath(), file);

  appendTelemetryEvent({ hook: 'PreToolUse', rule: 'read_cap', n: 1 });
  appendTelemetryEvent({ hook: 'PreToolUse', rule: 'secret', n: 2 });

  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  assert.equal(lines.length, 2);
  assert.deepEqual(JSON.parse(lines[0]), { hook: 'PreToolUse', rule: 'read_cap', n: 1 });
  assert.deepEqual(JSON.parse(lines[1]), { hook: 'PreToolUse', rule: 'secret', n: 2 });
});

test('H4: appendTelemetryEvent creates missing nested directories on ENOENT', (t) => {
  const dir = makeTmpDir(t);
  const file = path.join(dir, 'deep', 'nested', 'dirs', 'telemetry.jsonl');
  withTelemetryEnv(t, { RULE_GUARD_TELEMETRY_PATH: file, RULE_GUARD_TELEMETRY_DISABLE: undefined });

  appendTelemetryEvent({ hook: 'PostToolUse', rule: 'allow' });

  assert.ok(fs.existsSync(file));
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  assert.equal(lines.length, 1);
  assert.deepEqual(JSON.parse(lines[0]), { hook: 'PostToolUse', rule: 'allow' });
});

test('H4: RULE_GUARD_TELEMETRY_DISABLE=1 suppresses the telemetry file', (t) => {
  const dir = makeTmpDir(t);
  const file = path.join(dir, 'disabled.jsonl');
  withTelemetryEnv(t, { RULE_GUARD_TELEMETRY_PATH: file, RULE_GUARD_TELEMETRY_DISABLE: '1' });

  assert.equal(getTelemetryPath(), '');
  appendTelemetryEvent({ hook: 'PreInvocation', rule: 'context_cap' });
  assert.equal(fs.existsSync(file), false);
});

// ---------------------------------------------------------------------------
// H6 / H7 / H8 / H11: hook subprocess + source contract checks
// ---------------------------------------------------------------------------

test('H6: hook keeps a fresh live-PID lock file (no unlink)', (t) => {
  const { env, tmp } = isolatedEnv(t, { RULE_GUARD_LOCK_WAIT_MS: '60' });
  const convId = 'rg-h6-lock';
  const sDir = stateDirFor(tmp);
  fs.mkdirSync(sDir, { recursive: true });
  const lockPath = path.join(sDir, `${stateFileFor(convId)}.json.lock`);
  fs.writeFileSync(lockPath, `${process.pid}:${Date.now()}:deadbeef\n`, { mode: 0o600 });
  const lockIno = fs.lstatSync(lockPath).ino;

  const small = path.join(tmp, 'small.txt');
  fs.writeFileSync(small, 'a\nb\nc\n');

  const res = runHook(
    'PreToolUse',
    { hookEventName: 'PreToolUse', conversationId: convId, cwd: tmp, toolCall: { name: 'read_file', args: { Path: small } } },
    env
  );
  assert.equal(res.status, 0, `hook should fail-open: ${res.stderr}`);
  assert.ok(fs.existsSync(lockPath), 'fresh live lock must survive the hook run');
  assert.equal(fs.lstatSync(lockPath).ino, lockIno, 'lock file must not be replaced');
});

test('H7: hook recovers from corrupt state files and leaves no *.tmp debris', (t) => {
  const cases = [
    { name: 'array-container', write: '[]' },
    { name: 'wrong-containers', write: JSON.stringify({ recentLargeReads: {}, analyzedFiles: [], escapes: [], cmdFailures: [] }) },
  ];

  for (const c of cases) {
    const { env, tmp } = isolatedEnv(t);
    const convId = `rg-h7-${c.name}`;
    const sDir = stateDirFor(tmp);
    fs.mkdirSync(sDir, { recursive: true });
    fs.writeFileSync(path.join(sDir, `${stateFileFor(convId)}.json`), c.write);

    const small = path.join(tmp, 'small.txt');
    fs.writeFileSync(small, 'one\ntwo\n');

    const res = runHook(
      'PreToolUse',
      { hookEventName: 'PreToolUse', conversationId: convId, cwd: tmp, toolCall: { name: 'read_file', args: { Path: small } } },
      env
    );
    assert.equal(res.status, 0, `${c.name}: hook must exit 0, stderr=${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.decision, 'allow');

    const leftovers = fs.readdirSync(sDir).filter((f) => f.endsWith('.tmp'));
    assert.deepEqual(leftovers, [], `${c.name}: no leftover tmp files`);
  }
});

test('H8: sleepMs uses Atomics.wait, not a busy while (Date.now() < end) loop', () => {
  assert.ok(/Atomics\.wait\(/.test(RULE_GUARD_SRC), 'sleepMs must use Atomics.wait');
  assert.equal(
    RULE_GUARD_SRC.includes('while (Date.now() < end)'),
    false,
    'busy-wait sleep loop must be gone'
  );
});

test('H11: hasFreeRouterInstalled caches through a Map keyed by resolved FREE_ROUTER_BIN', () => {
  assert.ok(/_freeRouterInstalledCache\s*=\s*new Map\(\)/.test(RULE_GUARD_SRC), 'cache Map must exist');
  assert.ok(
    /path\.resolve\(FREE_ROUTER_BIN\)/.test(RULE_GUARD_SRC),
    'cache key must be path.resolve(FREE_ROUTER_BIN)'
  );
  assert.ok(
    /_freeRouterInstalledCache\.has\(/.test(RULE_GUARD_SRC) &&
      /_freeRouterInstalledCache\.set\(/.test(RULE_GUARD_SRC),
    'cache must be read and written via the Map API'
  );
});

test('H6: readLockInfo uses O_NOFOLLOW/fstatSync and unlinkIfSameInode uses lstatSync', () => {
  assert.ok(/O_NOFOLLOW/.test(RULE_GUARD_SRC), 'lock open must pass O_NOFOLLOW');
  assert.ok(/fs\.fstatSync\(fd\)/.test(RULE_GUARD_SRC), 'readLockInfo must fstatSync the fd');
  assert.ok(/fs\.lstatSync\(lockPath\)/.test(RULE_GUARD_SRC), 'unlinkIfSameInode must lstatSync the lock path');
});

test('P0: classifyGuardResult defaults non-allow denials to other and orders read_cap before write_cap', () => {
  const unknown = classifyGuardResult('PreToolUse', 'run_command', {
    decision: 'deny',
    reason: 'Blocked for an unclassified policy reason.',
  });
  assert.equal(unknown.rule, 'other');

  const readDenied = classifyGuardResult('PreToolUse', 'read_file', {
    decision: 'deny',
    reason:
      'Slice of big.js (500L) requests 200 lines. Also note free-router draft is mentioned here.',
  });
  assert.equal(readDenied.rule, 'read_cap');
  assert.equal(readDenied.subrule, 'single_cap');

  const streakDenied = classifyGuardResult('PreToolUse', 'read_file', {
    decision: 'deny',
    reason: '[rule-guard] 3 consecutive file reads across 2 files without calling free-router.',
  });
  assert.equal(streakDenied.rule, 'read_cap');
  assert.equal(streakDenied.subrule, 'consecutive');

  const cumDenied = classifyGuardResult('PreToolUse', 'read_file', {
    decision: 'deny',
    reason: '[rule-guard] Cumulative reads on unanalyzed foo.js (300L) would reach 180 lines.',
  });
  assert.equal(cumDenied.rule, 'read_cap');
  assert.equal(cumDenied.subrule, 'cum_cap');
});

test('P1: countLinesFast honors explicit maxCheckBytes cap', (t) => {
  const dir = makeTmpDir(t);
  const big = path.join(dir, 'capped-bytes.txt');
  fs.writeFileSync(big, 'x\n'.repeat(100_000));
  const capped = countLinesFast(big, 64 * 1024, 0);
  assert.ok(capped > 10_000, `expected substantial count, got ${capped}`);
  assert.ok(capped < 100_000, `expected byte-capped early stop, got ${capped}`);
});

test('P1: appendTelemetryEvent rotates up to 3 backup files (.1, .2, .3)', (t) => {
  const dir = makeTmpDir(t);
  const file = path.join(dir, 'telemetry.jsonl');
  withTelemetryEnv(t, { RULE_GUARD_TELEMETRY_PATH: file, RULE_GUARD_TELEMETRY_DISABLE: undefined });

  const overLimit = 'x'.repeat(2 * 1024 * 1024 + 16);
  for (let i = 1; i <= 4; i += 1) {
    fs.writeFileSync(file, `gen-${i}:${overLimit}`);
    appendTelemetryEvent({ hook: 'PreToolUse', gen: i });
  }
  assert.ok(fs.existsSync(file));
  assert.ok(fs.existsSync(`${file}.1`));
  assert.ok(fs.existsSync(`${file}.2`));
  assert.ok(fs.existsSync(`${file}.3`));
  assert.ok(fs.readFileSync(`${file}.1`, 'utf8').startsWith('gen-4:'));
  assert.ok(fs.readFileSync(`${file}.2`, 'utf8').startsWith('gen-3:'));
  assert.ok(fs.readFileSync(`${file}.3`, 'utf8').startsWith('gen-2:'));
});

test('P2: classifyGuardResult marks session state lock busy denial as hardSafety', () => {
  const res = classifyGuardResult('PreToolUse', 'run_command', {
    decision: 'deny',
    reason: '[rule-guard] Session state lock is busy; retry this call.',
  });
  assert.equal(res.hardSafety, true);
  assert.equal(res.rule, 'lock_timeout');
});

test('P2: maybePruneStateDir keeps stale live-PID locks and removes dead/orphan locks', (t) => {
  const { env, tmp } = isolatedEnv(t);
  const sDir = stateDirFor(tmp);
  fs.mkdirSync(sDir, { recursive: true });
  const stampPath = path.join(sDir, '.last-prune');
  fs.rmSync(stampPath, { force: true });

  const liveLock = path.join(sDir, 'live-pid.lock');
  const deadLock = path.join(sDir, 'dead-pid.lock');
  const orphanLock = path.join(sDir, 'orphan.lock');
  const staleMs = Date.now() - 60_000;
  const veryOldMs = Date.now() - 20 * 60_000;
  fs.writeFileSync(liveLock, `${process.pid}:${Date.now()}:live\n`, { mode: 0o600 });
  let deadPid = process.pid + 100_000;
  while (true) {
    try {
      process.kill(deadPid, 0);
      deadPid += 1;
    } catch (err) {
      if (err?.code === 'EPERM') deadPid += 1;
      else break;
    }
  }
  fs.writeFileSync(deadLock, `${deadPid}:${Date.now()}:dead\n`, { mode: 0o600 });
  fs.writeFileSync(orphanLock, 'no-pid\n', { mode: 0o000 });
  fs.utimesSync(liveLock, new Date(staleMs), new Date(staleMs));
  fs.utimesSync(deadLock, new Date(staleMs), new Date(staleMs));
  fs.utimesSync(orphanLock, new Date(veryOldMs), new Date(veryOldMs));

  const small = path.join(tmp, 'small.txt');
  fs.writeFileSync(small, 'a\nb\n');
  const res = runHook(
    'PreToolUse',
    { hookEventName: 'PreToolUse', conversationId: 'rg-prune-check', cwd: tmp, toolCall: { name: 'read_file', args: { Path: small } } },
    env
  );
  assert.equal(res.status, 0, `hook should fail-open: ${res.stderr}`);
  assert.ok(fs.existsSync(liveLock), 'stale-mtime live-PID lock must be kept');
  assert.equal(fs.existsSync(deadLock), false, 'dead-PID lock must be pruned');
  assert.equal(fs.existsSync(orphanLock), false, 'no-PID/orphan lock must be pruned');
});
