import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { detectUnboundedRootScan, isReadOnlyShellCommand } from '../opencode/plugins/delegation-guard/index.ts'

const ROOT = path.resolve(import.meta.dirname ?? path.dirname(new URL(import.meta.url).pathname), '..')
const HOOKS = path.join(ROOT, 'antigravity', 'hooks')

function tmpdir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'phase2-regression-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('delegation-guard: wrapper bypasses blocked, bounded commands allowed', () => {
  const blocked = [
    'sudo grep -rl foo /',
    'sudo -u root grep -rl foo /',
    'doas grep -rl foo /',
    'env FOO=1 grep -rl foo /',
    'env -u PATH grep -rl foo /',
    'nice -n 10 grep -rl foo /',
    'ionice -c 3 grep -rl foo /',
    'nohup grep -rl foo /',
    'setsid grep -rl foo /',
    'stdbuf -oL grep -rl foo /',
    'exec grep -rl foo /',
    'time -f %e grep -rl foo /',
    'builtin command -p grep -rl foo /',
    'timeout -s KILL 30 grep -rl foo /',
    'timeout -k 5 30 find / -name x',
    'sudo env -i nice -n 5 timeout -s KILL 30 grep -rl foo /',
    '/usr/bin/sudo /usr/bin/env grep -rl foo /',
  ]
  for (const cmd of blocked) {
    const err = detectUnboundedRootScan(cmd)
    assert.equal(typeof err, 'string', `expected error for: ${cmd}`)
    assert.ok(err && err.length > 0, `expected non-empty error for: ${cmd}`)
  }
  for (const cmd of ['sudo grep -rl foo ./src', 'env grep foo bar.txt', 'timeout -s KILL 30 ls -la']) {
    assert.equal(detectUnboundedRootScan(cmd), null, `expected null for: ${cmd}`)
  }
})

test('rule-guard: summarizeTelemetry includes bySubrule', async (t) => {
  const dir = tmpdir(t)
  const file = path.join(dir, 'telemetry.jsonl')
  const entries = [
    { rule: 'read_cap', subrule: 'read_cap:cum_cap', decision: 'deny' },
    { rule: 'read_cap', subrule: 'read_cap:cum_cap', decision: 'deny' },
    { rule: 'read_cap', subrule: 'read_cap:single_cap', decision: 'deny' },
  ]
  fs.writeFileSync(file, entries.map((e) => JSON.stringify(e)).join('\n') + '\n')
  const { summarizeTelemetry } = await import(pathToFileURL(path.join(HOOKS, 'rule-guard.mjs')).href)
  const res = summarizeTelemetry(file)
  assert.deepEqual(res.bySubrule, { 'read_cap:cum_cap': 2, 'read_cap:single_cap': 1 })
})

test('rule-guard: STATE_DIR TTL pruning and 500-entry eviction', (t) => {
  const dir = tmpdir(t)
  const now = Date.now()
  const stale = path.join(dir, 'stale.json')
  fs.writeFileSync(stale, '{}')
  fs.utimesSync(stale, new Date(now - 25 * 3600_000), new Date(now - 25 * 3600_000))

  for (let i = 0; i < 505; i++) {
    const p = path.join(dir, `live-${String(i).padStart(3, '0')}.json`)
    fs.writeFileSync(p, '{}')
    const ts = now - (505 - i) * 1000
    fs.utimesSync(p, new Date(ts), new Date(ts))
  }

  const small = path.join(dir, 'small.txt')
  fs.writeFileSync(small, 'hello\n')
  const res = spawnSync(process.execPath, [path.join(HOOKS, 'rule-guard.mjs'), 'PreToolUse'], {
    cwd: dir,
    encoding: 'utf8',
    input: JSON.stringify({
      toolCall: { name: 'read_file', args: { Path: small } },
      conversationId: 'phase2-state-prune-test',
      cwd: dir,
    }),
    env: {
      ...process.env,
      RULE_GUARD_STATE_DIR: dir,
      RULE_GUARD_TELEMETRY_DISABLE: '1',
      RULE_GUARD_AUDIT_ONLY: '1',
    },
  })
  assert.equal(res.status, 0, res.stderr)
  const jsonFiles = fs.readdirSync(dir).filter((f) => f.endsWith('.json'))
  assert.equal(fs.existsSync(stale), false, 'stale >25h json must be pruned')
  assert.ok(jsonFiles.length <= 500, `expected <=500 json state files, got ${jsonFiles.length}`)
})

test('rule-guard-shell: bounded git diff flags and head/tail/wc never measure diff lines', async () => {
  const { inspectShellLargeDiffBypass } = await import(pathToFileURL(path.join(HOOKS, 'rule-guard-shell.mjs')).href)
  const spy = {
    measureGitDiffLines: () => {
      throw new Error('measureGitDiffLines must not be called for bounded diff flags')
    },
  }
  const pipes = ['', ' | head -40', ' | tail -40', ' | wc -l']
  for (const flag of ['--stat', '--shortstat', '--numstat', '--name-only', '--name-status', '--summary']) {
    for (const pipe of pipes) {
      assert.deepEqual(inspectShellLargeDiffBypass(`git diff ${flag}${pipe}`, process.cwd(), spy), [])
    }
  }
})

test('subagent-model-guard: O_EXCL reclaim mutex + inode/token recheck + cold-cache backoff contract', () => {
  const src = fs.readFileSync(path.join(ROOT, 'opencode', 'plugins', 'subagent-model-guard', 'index.ts'), 'utf8')
  assert.match(src, /withCooldownsFileLock/)
  assert.match(src, /\.reclaim/)
  assert.match(src, /['"]wx['"]/)
  assert.match(src, /readLockFileInfo/)
  assert.match(src, /info2\.ino === info\.ino/)
  assert.match(src, /info2\.raw === info\.raw/)
  assert.match(src, /readJsonCooldownFile/)
  assert.match(src, /cold|cache|ENOENT|retry/i)
  assert.match(src, /sleepSyncMs/)
  assert.match(src, /backoff/i)
})

test('delegation-guard: env -S, time -o, and command -v/-V handling', () => {
  assert.equal(isReadOnlyShellCommand('env -S "rm -rf /tmp/x"'), false)
  assert.equal(isReadOnlyShellCommand('env --split-string="rm -rf /tmp/x"'), false)
  assert.equal(isReadOnlyShellCommand('env -S "grep -r foo /"'), false)
  assert.equal(isReadOnlyShellCommand('time -o /tmp/out ls'), false)
  assert.equal(isReadOnlyShellCommand('time --output=/tmp/out ls'), false)
  assert.equal(isReadOnlyShellCommand('command -v python3'), true)
  assert.equal(isReadOnlyShellCommand('command -V rm'), true)
  assert.equal(detectUnboundedRootScan('command -v grep -r foo /'), null)
  assert.equal(detectUnboundedRootScan('command -V grep -r foo /'), null)
})

test('rule-guard-shell: patch flags are not compact while git show --stat/--name-only are compact', async () => {
  const { inspectShellLargeDiffBypass } = await import(pathToFileURL(path.join(HOOKS, 'rule-guard-shell.mjs')).href)
  const bigSpy = { measureGitDiffLines: () => ({ diffLines: 400, fileCount: 3 }) }
  assert.equal(inspectShellLargeDiffBypass('git diff --stat -p', process.cwd(), bigSpy).length, 1)
  assert.equal(inspectShellLargeDiffBypass('git diff --numstat --patch', process.cwd(), bigSpy).length, 1)
  assert.equal(inspectShellLargeDiffBypass('git show --stat -p HEAD', process.cwd(), bigSpy).length, 1)
  assert.equal(inspectShellLargeDiffBypass('git show --stat HEAD', process.cwd(), bigSpy).length, 0)
  assert.equal(inspectShellLargeDiffBypass('git show --name-only HEAD', process.cwd(), bigSpy).length, 0)
  const neverSpy = {
    measureGitDiffLines: () => {
      throw new Error('measureGitDiffLines must not be called for git show -s / --no-patch')
    },
  }
  assert.deepEqual(inspectShellLargeDiffBypass('git show -s --stat HEAD', process.cwd(), neverSpy), [])
  assert.deepEqual(inspectShellLargeDiffBypass('git show --no-patch HEAD', process.cwd(), neverSpy), [])
})
