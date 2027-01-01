import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, beforeEach, test } from 'node:test';

const room = fs.mkdtempSync(path.join(os.tmpdir(), 'economy-'));
process.env.AI_CONFIG_GUARD_STATE_DIR = path.join(room, 'state');
process.env.AI_CONFIG_FORCE_FREE_ROUTER_OK = '1';
process.env.RTK_DISABLED = '1';
const { describe, remind } = await import('../guards/lib/economy.mjs');
const { createGuard } = await import('../guards/lib/guard.mjs');
after(() => fs.rmSync(room, { recursive: true, force: true }));

let session = 0;
let folder;
beforeEach(() => {
  session += 1;
  folder = fs.mkdtempSync(path.join(room, 'work-'));
});

const text = (count, word = 'line') => Array.from({ length: count }, (_, index) => `${word} ${index}`).join('\n');
const put = (name, content) => {
  fs.writeFileSync(path.join(folder, name), content);
  return path.join(folder, name);
};
const call = (tool, input) => remind('claude', `s${session}`, tool, input, folder);
const git = (...args) => execFileSync('git', ['-C', folder, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { stdio: 'pipe' });

test('a big file is announced once, then read', () => {
  const file = put('big.txt', text(300));
  assert.match(call('Read', { file_path: file }), /300 lines.*free_analyze_files.*said once/);
  assert.equal(call('Read', { file_path: file }), null);
  assert.equal(call('Read', { file_path: put('other.txt', text(900)) }), null);
});

test('a part of a big file, a picture or a missing file say nothing', () => {
  const file = put('big.txt', text(900));
  assert.equal(call('Read', { file_path: file, offset: 100, limit: 120 }), null);
  assert.equal(call('view_file', { AbsolutePath: file, StartLine: 100, EndLine: 250 }), null);
  assert.equal(call('Read', { file_path: put('image.png', `\0${text(900)}`) }), null);
  assert.equal(call('Read', { file_path: path.join(folder, 'missing') }), null);
});

test('several medium files add up, the same one does not', () => {
  const files = ['a', 'b', 'c'].map((name) => put(name, text(90)));
  for (let again = 0; again < 4; again += 1) assert.equal(call('Read', { file_path: files[0] }), null);
  assert.equal(call('Read', { file_path: files[1] }), null);
  assert.match(call('Read', { file_path: files[2] }), /270 lines/);
});

test('a free model silences the reminders, whatever its tool is called', () => {
  const names = [
    ['mcp__free-router__free_ask', {}],
    ['MCP:free_analyze_files', {}],
    ['CallDynamicTool', { namespace: 'free-router', toolName: 'free_write_draft', arguments: {} }],
    ['call_mcp_tool', { ServerName: 'free-router', ToolName: 'free_agent_task', Arguments: '{}' }],
    ['Bash', { command: '~/.local/bin/free-router review --diff' }],
  ];
  const file = put('big.txt', text(300));
  for (const [name, input] of names) {
    session += 1;
    assert.equal(call(name, input), null);
    assert.equal(call('Read', { file_path: file }), null, name);
    assert.equal(call('Write', { file_path: path.join(folder, 'new.py'), content: text(200) }), null, name);
  }
});

test('a new long file is announced, a short one is not', () => {
  const file = path.join(folder, 'new.py');
  assert.equal(call('Write', { file_path: file, content: text(70) }), null);
  assert.match(call('Write', { file_path: file, contents: text(120) }), /120 lines.*free_write_draft/);
});

test('a small change stays small even when the whole file is sent', () => {
  const before = text(400);
  const file = put('code.py', before);
  const input = { file_path: file, content: before.replace('line 200', 'changed') };
  assert.deepEqual(describe('Write', input, folder), { kind: 'edit', files: [[file, 1]] });
});

test('edits in three files are announced when they are long', () => {
  const edit = (name, count) => call('Edit', { file_path: path.join(folder, name), old_string: 'x', new_string: text(count) });
  for (const name of ['a', 'b', 'c', 'd']) assert.equal(edit(name, 5), null);
  session += 1;
  assert.equal(edit('a', 60), null);
  assert.equal(edit('b', 60), null);
  assert.match(edit('c', 2), /3 files, 122 lines.*free_agent_task/);
  assert.equal(edit('c', 2), null);
});

test('a Codex patch is measured file by file', () => {
  const patch = (kind, name, count) => `*** ${kind} File: ${name}\n${kind === 'Update' ? '@@\n' : ''}${text(count).replace(/^/gm, '+')}\n`;
  const send = (...parts) => call('apply_patch', { input: `*** Begin Patch\n${parts.join('')}*** End Patch` });
  assert.equal(send(patch('Update', 'a', 9), patch('Update', 'b', 9), patch('Update', 'c', 9)), null);
  assert.match(send(patch('Add', 'new.py', 120)), /120 lines/);
  assert.match(send(patch('Update', 'd', 50), patch('Update', 'e', 50)), /5 files, 127 lines/);
});

test('only a plain reading command counts as reading', () => {
  put('big.txt', text(300));
  for (const command of ['cat big.txt | head -5', 'cat big.txt > copy', 'head -20 big.txt', 'wc -l big.txt', 'ls']) {
    assert.equal(call('Bash', { command }), null, command);
  }
  assert.match(call('Bash', { command: 'rtk cat big.txt' }), /300 lines/);
});

test('a large diff is announced, and measuring it never writes a file', () => {
  git('init', '-q');
  put('code.txt', text(10));
  git('add', '.');
  git('commit', '-qm', 'start');
  put('code.txt', text(300, 'new'));
  assert.equal(call('Bash', { command: 'git diff --stat' }), null);
  assert.equal(call('Bash', { command: 'git diff --output=leak.txt' }), null);
  assert.equal(fs.existsSync(path.join(folder, 'leak.txt')), false);
  assert.match(call('Bash', { command: 'git diff' }), /310 lines.*review/);
});

test('searches are redirected only where a code map exists', () => {
  const search = () => call('Grep', { pattern: 'x', path: folder });
  for (let count = 0; count < 5; count += 1) assert.equal(search(), null);
  fs.mkdirSync(path.join(folder, '.codegraph'));
  put('.codegraph/codegraph.db', '');
  session += 1;
  const answers = [search(), search(), search(), search()];
  assert.deepEqual(answers.map(Boolean), [false, false, true, false]);
  session += 1;
  call('mcp__codegraph__codegraph_explore', { query: 'x' });
  for (let count = 0; count < 5; count += 1) assert.equal(search(), null);
});

test('without free-router nothing is said', () => {
  const file = put('big.txt', text(300));
  assert.equal(remind('claude', `s${session}`, 'Read', { file_path: file }, folder, { freeRouterInstalled: false }), null);
});

test('safety comes before the reminder, under every tool name', async () => {
  const guard = createGuard('claude');
  const ask = async (tool_name, tool_input) => {
    const { stdoutObj } = await guard('PreToolUse', { tool_name, tool_input, session_id: `s${session}`, cwd: folder });
    return stdoutObj.hookSpecificOutput ?? {};
  };
  put('.env', text(300));
  for (const [tool, input] of [
    ['Read', { file_path: '.env' }],
    ['StrReplace', { path: '.env', old_string: 'a', new_string: 'b' }],
    ['Shell', { command: 'cat .env' }],
  ]) {
    const answer = await ask(tool, input);
    assert.equal(answer.permissionDecision, 'deny', tool);
    assert.match(answer.permissionDecisionReason, /secret/i, tool);
  }
  put('big.txt', text(300));
  assert.match((await ask('Read', { file_path: 'big.txt' })).permissionDecisionReason, /300 lines/);
  assert.deepEqual(await ask('Read', { file_path: 'big.txt' }), {});
});
