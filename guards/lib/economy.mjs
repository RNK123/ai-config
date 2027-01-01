// Reminders to hand routine work to free models: one policy for every assistant.
//
// A reminder of each kind comes at most once every ten minutes, and using a free model
// silences them for ten minutes. Calling the tool again is a decision: it goes through.
// Nothing here is about safety, see guard-core.mjs for that.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { isFreeRouterInstalled, parsePatchFileDetails, resolveTargetPath, updateState } from './guard-core.mjs';

export const LIMITS = { readLines: 200, writeLines: 80, editLines: 100, files: 3, diffLines: 150, searches: 3 };
const WINDOW_MS = 10 * 60 * 1000;
const MAX_BYTES = 2 * 1024 * 1024;

const FREE = new Set(['free_analyze_files', 'free_write_draft', 'free_agent_task', 'free_ask']);
const READ = new Set(['read', 'read_file', 'view_file']);
const WRITE = new Set(['write', 'write_file', 'write_to_file']);
const EDIT = new Set(['edit', 'multiedit', 'notebookedit', 'edit_file', 'replace_file_content', 'multi_replace_file_content']);
const SEARCH = new Set(['grep', 'grep_search']);
const SHELL = new Set(['bash', 'shell', 'exec_command', 'shell_command', 'run_command']);

const countLines = (text) => (typeof text === 'string' && text ? text.replace(/\n$/, '').split('\n').length : 0);
const sum = (numbers) => numbers.reduce((total, number) => total + number, 0);

/** Text of a file, '' for images, programs and huge files, null when it does not exist. */
function contentOf(file) {
  try {
    const info = fs.statSync(file);
    const content = info.isFile() && info.size <= MAX_BYTES ? fs.readFileSync(file, 'utf8') : '';
    return content.includes('\0') ? '' : content;
  } catch {
    return null;
  }
}

/** Lines of `after` that are not in `before`: a small change stays small, however it is sent. */
function changedLines(before, after) {
  const known = new Map();
  for (const line of before.split('\n')) known.set(line, (known.get(line) ?? 0) + 1);
  let changed = 0;
  for (const line of String(after).split('\n')) {
    const left = known.get(line) ?? 0;
    if (left) known.set(line, left - 1);
    else changed += 1;
  }
  return changed;
}

function linesRead(content, args) {
  const total = countLines(content);
  const start = Math.max(1, Number(args.offset ?? args.StartLine) || 1);
  const end = Number(args.EndLine) || (Number(args.limit) ? start + Number(args.limit) - 1 : total);
  return Math.max(0, Math.min(end, total) - start + 1);
}

function linesEdited(args) {
  const parts = args.edits ?? args.Edits ?? args.ReplacementChunks ?? [args];
  return sum(
    (Array.isArray(parts) ? parts : []).map((part) =>
      Math.max(
        countLines(part?.old_string ?? part?.Target ?? part?.TargetContent),
        countLines(part?.new_string ?? part?.new_source ?? part?.Replacement ?? part?.ReplacementContent),
      ),
    ),
  );
}

function diffLines(args, cwd) {
  // Only plain options are measured: some others make git write a file or run a program.
  if (args.some((arg) => arg.startsWith('-') && !/^(?:--|--staged|--cached|--patch|--no-color|-[pwb]|-U\d+)$/.test(arg))) return 0;
  try {
    const options = { cwd, encoding: 'utf8', timeout: 1500, stdio: ['ignore', 'pipe', 'ignore'] };
    const summary = execFileSync('git', [args[0], '--shortstat', '--no-ext-diff', '--no-textconv', ...args.slice(1)], options);
    return sum([...summary.matchAll(/(\d+) (?:insertion|deletion)/g)].map((match) => Number(match[1])));
  } catch {
    return 0;
  }
}

function describeCommand(command, cwd) {
  const text = command.trim().replace(/^rtk\s+/, '');
  if (/(?:^|[\s;|&/])free-router\s+(?:ask|analyze|draft|agent|review)\b/.test(text)) return { kind: 'free' };
  if (/(?:^|[\s;|&/])codegraph\s+explore\b/.test(text)) return { kind: 'map' };
  if (/^(?:rg|grep)\s/.test(text)) return { kind: 'search', files: [[`search ${Math.random()}`, 1]] };
  if (/[|;&<>$`"'\n]/.test(text)) return null; // filtered or combined: not a plain reading
  const [program, ...args] = text.split(/\s+/);
  if (['cat', 'bat', 'nl', 'less'].includes(program)) {
    const files = args.filter((arg) => !arg.startsWith('-')).map((arg) => resolveTargetPath(arg, cwd));
    return { kind: 'read', files: files.map((file) => [file, countLines(contentOf(file))]) };
  }
  if (program === 'git' && ['diff', 'show'].includes(args[0])) return { kind: 'diff', files: [['diff', diffLines(args, cwd)]] };
  return null;
}

/** What a tool call amounts to, whichever assistant makes it and whatever it calls its tools. */
export function describe(toolName, input, cwd) {
  const args = input && typeof input === 'object' ? input : {};
  // Some assistants reach external tools through one generic tool.
  const name = String(args.toolName ?? args.ToolName ?? toolName ?? '').split(/__|:/).pop().toLowerCase();
  if (FREE.has(name)) return { kind: 'free' };
  if (name === 'codegraph_explore') return { kind: 'map' };
  if (SEARCH.has(name)) return { kind: 'search', files: [[`search ${Math.random()}`, 1]] };
  if (SHELL.has(name)) return describeCommand(String(args.command ?? args.cmd ?? args.CommandLine ?? ''), cwd);
  if (name === 'apply_patch') {
    const parts = parsePatchFileDetails(args.patch ?? args.input ?? args.raw ?? '', cwd).filter((part) => part.kind !== 'delete');
    const created = parts.find((part) => part.kind === 'add' && part.addedLines > LIMITS.writeLines);
    if (created) return { kind: 'write', files: [[created.path, created.addedLines]] };
    return { kind: 'edit', files: parts.map((part) => [part.path, part.changedLines]) };
  }
  const raw = args.file_path ?? args.path ?? args.Path ?? args.AbsolutePath ?? args.TargetFile ?? args.notebook_path;
  const file = raw && resolveTargetPath(String(raw), cwd);
  if (!file) return null;
  if (READ.has(name)) return { kind: 'read', files: [[file, linesRead(contentOf(file), args)]] };
  if (EDIT.has(name)) return { kind: 'edit', files: [[file, linesEdited(args)]] };
  if (!WRITE.has(name)) return null;
  const after = args.content ?? args.contents ?? args.Content ?? args.CodeContent ?? '';
  const before = contentOf(file);
  if (before === null) return { kind: 'write', files: [[file, countLines(after)]] };
  return { kind: 'edit', files: [[file, changedLines(before, after)]] };
}

function hasCodeMap(folder) {
  for (let at = path.resolve(folder); ; at = path.dirname(at)) {
    if (fs.existsSync(path.join(at, '.codegraph', 'codegraph.db'))) return true;
    if (at === path.dirname(at) || fs.existsSync(path.join(at, '.git'))) return false;
  }
}

/** The reminder this call deserves, given what was done in the last ten minutes. */
function advice({ kind, files }, seen, cwd) {
  const own = sum(files.map(([, lines]) => lines));
  const others = Object.entries(seen).filter(([file]) => kind === 'edit' || !files.some(([name]) => name === file));
  const count = new Set([...others, ...files].map(([file]) => file)).size;
  const total = own + sum(others.map(([, entry]) => entry.lines));
  if (kind === 'read' && (own > LIMITS.readLines || (count >= LIMITS.files && total > LIMITS.readLines))) {
    return `That makes ${total} lines to read. A free model can read them and answer your question: free_analyze_files, or free-router analyze.`;
  }
  if (kind === 'write' && own > LIMITS.writeLines) {
    return `A new file of ${own} lines. A free model can write it from your specification: free_write_draft, or free-router draft.`;
  }
  if (kind === 'edit' && count >= LIMITS.files && total >= LIMITS.editLines) {
    return `Edits in ${count} files, ${total} lines. If they are mechanical, a free model can make them: free_agent_task, or free-router agent.`;
  }
  if (kind === 'diff' && own > LIMITS.diffLines) {
    return `This diff changes ${own} lines. Have a free model review it first: free-router review --diff.`;
  }
  if (kind === 'search' && count >= LIMITS.searches && hasCodeMap(cwd)) {
    return 'This repository has a code map: one codegraph_explore call usually replaces several searches.';
  }
  return null;
}

/** The reminder to give instead of running this call, or null to let it run. */
export function remind(harness, sessionId, toolName, input, cwd = process.cwd(), options = {}) {
  if (!isFreeRouterInstalled(options)) return null;
  const call = describe(toolName, input, cwd);
  if (!call) return null;
  return updateState(harness, sessionId, (state) => {
    const now = Date.now();
    const recent = (entries) => Object.fromEntries(Object.entries(entries ?? {}).filter(([, entry]) => now - entry.ts < WINDOW_MS));
    const memory = (state.economy ??= {});
    const said = (memory.said = recent(memory.said));
    if (!call.files) {
      said[call.kind] = { ts: now };
      return null;
    }
    const seen = (memory[call.kind] = recent(memory[call.kind]));
    const silent = said[call.kind] || said[call.kind === 'search' ? 'map' : 'free'];
    const message = silent ? null : advice(call, seen, cwd);
    if (message) {
      said[call.kind] = { ts: now };
      return `${message} This is said once: if doing it directly is the better choice, call the tool again.`;
    }
    for (const [file, lines] of call.files) {
      seen[file] = { lines: lines + (call.kind === 'edit' ? (seen[file]?.lines ?? 0) : 0), ts: now };
    }
    return null;
  });
}
