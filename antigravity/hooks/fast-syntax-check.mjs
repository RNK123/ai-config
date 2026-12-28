#!/usr/bin/env node
// Fast PostToolUse syntax check for Antigravity (< 80 ms, strictly fail-open).
// Returns {} on valid files (zero noise); only sets overwriteResult when a
// genuine syntax error is detected so the agent fixes it before wasting a test turn.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import vm from 'node:vm';

const MAX_BYTES = 262_144; // 256 KiB cap for instant checks
const EXEC_TIMEOUT_MS = 2000;
const CHECKED_EXTS = new Set(['.json', '.py', '.js', '.mjs', '.cjs', '.sh', '.bash']);

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

export function resolveTarget(args, cwd) {
  const raw = args?.Path ?? args?.TargetFile ?? args?.AbsolutePath ?? args?.path ?? args?.file_path ?? '';
  if (typeof raw !== 'string' || !raw.trim()) return '';
  return path.isAbsolute(raw) ? path.normalize(raw) : path.resolve(cwd || process.cwd(), raw);
}

function trimErr(msg) {
  return String(msg || '')
    .replace(/\r/g, '')
    .trim()
    .slice(0, 450);
}

function runCheck(cmd, argv) {
  try {
    execFileSync(cmd, argv, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: EXEC_TIMEOUT_MS,
    });
    return null;
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.killed) return null; // tool missing or timed out -> fail open
    const stderr = trimErr(err?.stderr || err?.stdout || err?.message);
    return stderr || 'Syntax check failed';
  }
}

function isJsoncPath(filePath) {
  const basename = path.basename(filePath);
  return /^(?:ts|js)config(?:\..+)?\.json$/i.test(basename)
    || (filePath.includes('/.vscode/') && filePath.endsWith('.json'));
}

export function checkFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (!CHECKED_EXTS.has(ext)) return null;

  let st;
  try {
    st = fs.statSync(filePath);
  } catch {
    return null;
  }
  if (!st.isFile() || st.size === 0 || st.size > MAX_BYTES) return null;

  if (ext === '.json') {
    if (isJsoncPath(filePath)) return null;
    try {
      JSON.parse(fs.readFileSync(filePath, 'utf8'));
      return null;
    } catch (err) {
      return trimErr(err?.message || 'Invalid JSON');
    }
  }
  if (ext === '.py') {
    return runCheck('python3', [
      '-c',
      'import ast, sys\ntry:\n  with open(sys.argv[1], "rb") as f:\n    ast.parse(f.read(), filename=sys.argv[1])\nexcept SyntaxError as e:\n  print(f"{e.__class__.__name__}: {e.msg} (line {e.lineno}, col {e.offset})", file=sys.stderr)\n  sys.exit(1)',
      filePath,
    ]);
  }
  if (ext === '.js' || ext === '.cjs') {
    try {
      let src = fs.readFileSync(filePath, 'utf8');
      if (src.startsWith('#!')) src = src.replace(/^#![^\n]*/, '');
      new vm.Script(src, { filename: filePath });
      return null;
    } catch (err) {
      const msg = String(err?.message || '');
      if (/\b(?:import|export)\b|Cannot use import statement|Unexpected token 'export'/.test(msg)) {
        return runCheck(process.execPath, ['--check', filePath]);
      }
      return trimErr(err?.stack?.split('\n').slice(0, 4).join('\n') || msg || 'SyntaxError');
    }
  }
  if (ext === '.mjs') {
    return runCheck(process.execPath, ['--check', filePath]);
  }
  if (ext === '.sh' || ext === '.bash') {
    return runCheck('bash', ['-n', filePath]);
  }
  return null;
}

export function runFastSyntaxCheck(payload) {
  try {
    if (typeof payload?.error === 'string' && payload.error.trim()) return {};
    const args = payload?.toolCall?.args;
    const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
    const target = resolveTarget(args, cwd);
    if (!target) return {};
    const syntaxErr = checkFile(target);
    if (!syntaxErr) return {};
    const base = path.basename(target);
    return {
      overwriteResult:
        `Edit saved to ${base}, BUT fast syntax check failed (fix before running tests):\n${syntaxErr}`,
    };
  } catch {
    return {};
  }
}

function main() {
  try {
    const raw = readStdin();
    if (!raw || !raw.trim()) {
      process.stdout.write('{}');
      return;
    }
    const payload = JSON.parse(raw);
    process.stdout.write(JSON.stringify(runFastSyntaxCheck(payload)));
  } catch {
    process.stdout.write('{}');
  }
}

const isDirectCli = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isDirectCli) {
  main();
}
