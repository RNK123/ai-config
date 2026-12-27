#!/usr/bin/env node
// Fast PostToolUse syntax check for Antigravity (< 80 ms, strictly fail-open).
// Returns {} on valid files (zero noise); only sets overwriteResult when a
// genuine syntax error is detected so the agent fixes it before wasting a test turn.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const MAX_BYTES = 262_144; // 256 KiB cap for instant checks
const EXEC_TIMEOUT_MS = 2000;

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function resolveTarget(args, cwd) {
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

function checkFile(filePath) {
  let st;
  try {
    st = fs.statSync(filePath);
  } catch {
    return null;
  }
  if (!st.isFile() || st.size === 0 || st.size > MAX_BYTES) return null;

  const ext = path.extname(filePath).toLowerCase();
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
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    return runCheck(process.execPath, ['--check', filePath]);
  }
  if (ext === '.sh' || ext === '.bash') {
    return runCheck('bash', ['-n', filePath]);
  }
  return null;
}

function main() {
  try {
    const raw = readStdin();
    if (!raw || !raw.trim()) {
      process.stdout.write('{}');
      return;
    }
    const payload = JSON.parse(raw);
    if (typeof payload?.error === 'string' && payload.error.trim()) {
      process.stdout.write('{}');
      return;
    }
    const args = payload?.toolCall?.args;
    const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
    const target = resolveTarget(args, cwd);
    if (!target) {
      process.stdout.write('{}');
      return;
    }
    const syntaxErr = checkFile(target);
    if (!syntaxErr) {
      process.stdout.write('{}');
      return;
    }
    const base = path.basename(target);
    process.stdout.write(
      JSON.stringify({
        overwriteResult:
          `Edit saved to ${base}, BUT fast syntax check failed (fix before running tests):\n${syntaxErr}`,
      })
    );
  } catch {
    process.stdout.write('{}');
  }
}

main();
