#!/usr/bin/env node
// Deterministic rule-enforcement hook for Antigravity (PreToolUse + PreInvocation).
// Strictly fail-open (< 30 ms). Enforces:
//   1. PreToolUse(read_file|view_file): hard-blocks protected secret files (no escape hatch);
//      blocks unsliced reads and huge slices > 300 lines (tightened to 150 lines when context >= 155K),
//      redirecting to free-router analyze, with 1-retry escape hatch.
//   2. PreToolUse(write_file|write_to_file): blocks creating new standalone files > 60 lines
//      (tests/docs/scripts/fixtures) or > 100 lines (other new files), redirecting to
//      free-router draft, with 1-retry escape hatch.
//   3. PreToolUse(run_command): hard-blocks shell commands reading protected secret files or printing
//      API key/token env vars; auto-wraps unwrapped heavy build/test/lint commands with
//      ~/.local/bin/bg-build (or bench-run for benchmarks) and caps -j / --maxWorkers > 4.
//   4. PreToolUse(swarm): auto-appends mandatory rule footer (exact free-router CLI syntax,
//      codegraph, bg-build/bench-run, 170K cap) to non-monitor worker briefs; blocks forbidden models.
//   5. PreInvocation: tracks latest context size and injects warnings at 140K / 155K / 170K / 185K.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_UNSLICED_LINES = 300;
const HIGH_CTX_MAX_READ_LINES = 150;
const HIGH_CTX_THRESHOLD = 155_000;
const MAX_NEW_DRAFTABLE_LINES = 60;
const MAX_NEW_GENERAL_LINES = 100;
const ESCAPE_TTL_MS = 3 * 60 * 1000;
const STATE_DIR = path.join(os.tmpdir(), `agy-rule-guard-${process.getuid?.() ?? 'user'}`);

const ALLOWLIST_BASENAMES = new Set([
  'SKILL.md',
  'GEMINI.md',
  'HANDOFF.md',
  'AGENTS.md',
  'CLAUDE.md',
  'plan.json',
]);

const WRITE_SKIP_PATH_RE = /(?:^|\/)(?:\.system_generated|\.git|antigravity\/brain)(?:\/|$)/;
const DRAFTABLE_FILE_RE = /(?:^|\/)(?:tests?|__tests__|specs?|scripts?|docs?|fixtures?|mocks?)\/|\.(?:test|spec)\.[a-z0-9]+$|\.md$/i;

const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp', '.avif',
  '.pdf', '.mp3', '.wav', '.ogg', '.mp4', '.webm', '.mov', '.mkv',
  '.zip', '.tar', '.gz', '.zst', '.wasm', '.so', '.dylib', '.dll', '.exe',
]);

const FORBIDDEN_SWARM_MODEL_RE = /\b(carbon|opus)\b|helium.*xhigh|xhigh.*helium/i;

const BENCH_SEGMENT_RE = /^(?:(?:[\w./-]*\/)?vitest\b[^\n]*\bbench\b|cargo\s+bench\b|pytest\b[^\n]*--benchmark|go\s+test\b[^\n]*-bench\b|hyperfine\b)/i;

const HEAVY_BUILD_SEGMENT_RE = /^(?:(?:[\w./-]*\/)?(?:vitest|jest|pytest|tsdown|tsc|gradle|gradlew|ninja|oxlint|jscpd|esbuild|rollup|webpack|turbo)\b|cargo\s+(?:build|test|clippy|check)\b|cmake\s+--build\b|make(?:\s+|$)|vite\s+build\b|(?:pnpm|npm|yarn|bun)\s+(?:run\s+)?(?:build(?::[\w-]+)?|test(?::[\w-]+)?|check(?::[\w-]+)?|lint(?::[\w-]+)?|typecheck(?::[\w-]+)?|bundle(?::[\w-]+)?|duplication|--filter\b[^\n]*\b(?:build|test|bundle|check|lint)\b)|go\s+(?:build|test)\b)/i;

const ALREADY_WRAPPED_RE = /(?:^|[\s;&|(])(?:~\/\.local\/bin\/|\/home\/[^/\s]+\/\.local\/bin\/)?(?:bg-build|bench-run)\b|BG_BUILD_DISABLE=1|BENCH_RUN_NO_LOCK=1/;

const HOME_DIR = os.homedir();
const PROTECTED_SECRET_REL_PATHS = [
  '.gemini/config/free-router.env',
  '.gemini/.env',
  '.config/opencode/service.json',
  '.dsh/.credentials.yaml',
  '.config/antigravity/byok-secrets.json',
  '.netrc',
];

function realpathSafe(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.normalize(p);
  }
}

const PROTECTED_SECRET_ABS_SET = new Set(
  PROTECTED_SECRET_REL_PATHS.flatMap((rel) => {
    const joined = path.join(HOME_DIR, rel);
    return [path.normalize(joined), realpathSafe(joined)];
  })
);
const SSH_DIR_ABS = realpathSafe(path.join(HOME_DIR, '.ssh'));

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const HOME_PREFIX_PATTERN = `(?:~|\\$HOME|\\$\\{HOME\\}|${escapeRegExp(HOME_DIR)})`;
const PROTECTED_SECRET_CMD_RE = new RegExp(
  `(?:^|[\\s"'=:(<])(?:` +
    `${HOME_PREFIX_PATTERN}\\/(?:` +
    `\\.gemini\\/config\\/free-router\\.env|` +
    `\\.gemini\\/\\.env|` +
    `\\.config\\/opencode\\/service\\.json|` +
    `\\.dsh\\/\\.credentials\\.yaml|` +
    `\\.config\\/antigravity\\/byok-secrets\\.json|` +
    `\\.netrc|` +
    `\\.ssh\\/id_[A-Za-z0-9._-]+(?<!\\.pub)` +
    `)|` +
    `(?:\\/|^)\\.gemini\\/(?:config\\/free-router\\.env|\\.env)|` +
    `(?:\\/|^)\\.config\\/opencode\\/service\\.json|` +
    `(?:\\/|^)\\.dsh\\/\\.credentials\\.yaml|` +
    `(?:\\/|^)\\.config\\/antigravity\\/byok-secrets\\.json` +
    `)(?=$|[\\s"'\\);|&>])`
);

const SAFE_SECRET_FILE_VERB_RE = /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*)(?:ls|stat|chmod|chown|test|\[|\[\[|source|\.)(?:\s|$)/;
const SECRET_ENV_VAR_EXPANSION_RE = /\$(?:\{)?[A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|GH_TOKEN|GITHUB_TOKEN)\b/;
const SECRET_ENV_NAME_RE = /(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|GH_TOKEN|GITHUB_TOKEN|PASSWORD|PASSWD|CREDENTIAL)/i;
const ENV_PRINT_CMD_RE = /\b(?:echo|printf|printenv|env|export\s+-p|declare\s+-[a-zA-Z]*x[a-zA-Z]*)\b/;

const SWARM_BRIEF_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  '- Tier 0 (`~/.local/bin/free-router`, $0 quota, exact CLI syntax):\n' +
  '  • Analyze >300L files/logs (returns line-numbered findings): `~/.local/bin/free-router analyze -i "<question>" <file1> [file2...]`\n' +
  '  • Draft new standalone files >60L (tests/docs/scripts/boilerplate): `~/.local/bin/free-router draft -o <out_path> -i "<spec>" -c <ref1> [ref2...]`\n' +
  '- CodeGraph: run `codegraph explore "<query>"` BEFORE grep/find/read_file whenever `.codegraph/` exists.\n' +
  '- Builds/tests/benchmarks: wrap builds/tests/linters with `~/.local/bin/bg-build` (cap `-j4`/`--maxWorkers=4`; serialized via lock) and benchmarks with `~/.local/bin/bench-run`.\n' +
  '- Context cap: stay < 170K tokens (slices <= 250L; tightened to <= 150L above 155K); wrap up and post if nearing 140K.';

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function ensureStateDir() {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  } catch {
    // ignore
  }
}

function stateFileFor(convId) {
  const safe = crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 16);
  return path.join(STATE_DIR, `${safe}.json`);
}

function loadState(convId) {
  try {
    const raw = fs.readFileSync(stateFileFor(convId), 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveState(convId, state) {
  try {
    ensureStateDir();
    const target = stateFileFor(convId);
    const tmp = `${target}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    fs.renameSync(tmp, target);
    return true;
  } catch {
    return false;
  }
}

function resolveFilePath(rawPath, cwd) {
  if (!rawPath || typeof rawPath !== 'string') return '';
  const expanded =
    rawPath === '~'
      ? HOME_DIR
      : rawPath.startsWith('~/')
        ? path.join(HOME_DIR, rawPath.slice(2))
        : rawPath;
  return path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(cwd || process.cwd(), expanded);
}

export function isProtectedSecretPath(rawPath, cwd) {
  const resolved = resolveFilePath(rawPath, cwd);
  if (!resolved) return false;
  const real = realpathSafe(resolved);
  for (const candidate of [resolved, real]) {
    if (PROTECTED_SECRET_ABS_SET.has(candidate)) return true;
    const dir = path.dirname(candidate);
    const base = path.basename(candidate);
    if ((dir === SSH_DIR_ABS || dir === path.join(HOME_DIR, '.ssh')) && /^id_[A-Za-z0-9._-]+$/.test(base) && !base.endsWith('.pub')) {
      return true;
    }
  }
  return false;
}

export function checkSecretCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const rawSegments = cmdLine
    .split(/(?:&&|\|\||[;\n|])+/)
    .map((s) => s.trim().replace(/^\(+\s*/, '').replace(/\s*\)+$/, ''))
    .filter(Boolean);

  for (const seg of rawSegments) {
    if (PROTECTED_SECRET_CMD_RE.test(seg)) {
      const hasSubshell = /\$\(|`|<[(]/.test(seg);
      if (!SAFE_SECRET_FILE_VERB_RE.test(seg) || hasSubshell) {
        return '[rule-guard] Blocked shell command accessing a protected secret/credential file. Use sanitized templates or `free-router status`/`health` instead.';
      }
    }

    if (SECRET_ENV_VAR_EXPANSION_RE.test(seg) && ENV_PRINT_CMD_RE.test(seg)) {
      return '[rule-guard] Blocked shell command printing an API key or secret environment variable.';
    }

    // Block full-environment dumps (bare env/printenv/export -p/declare -x/bare set)
    const stripped = seg.replace(/^(?:command\s+|builtin\s+)/, '').trim();
    if (/^printenv(?:\s+(?:-[0a-zA-Z]+\s*)*)?$/.test(stripped)) {
      return '[rule-guard] Blocked bare `printenv` dump (can leak API keys in environment). Query a specific non-secret variable instead.';
    }
    const printenvArg = stripped.match(/^printenv(?:\s+-[0a-zA-Z]+)*\s+(.+)$/);
    if (printenvArg && SECRET_ENV_NAME_RE.test(printenvArg[1])) {
      return '[rule-guard] Blocked `printenv` on a secret/API-key environment variable.';
    }
    if (/^env(?:\s+(?:-0|--null|-u\s+\S+))*$/.test(stripped)) {
      return '[rule-guard] Blocked bare `env` dump (can leak API keys in environment).';
    }
    if (/^export(?:\s+-p)?$/.test(stripped) || /^declare\s+-[a-zA-Z]*x[a-zA-Z]*$/.test(stripped) || /^set$/.test(stripped)) {
      return '[rule-guard] Blocked shell environment dump (`export -p`/`declare -x`/`set`) that can leak API keys.';
    }
  }
  return null;
}

function countLinesFast(filePath, maxCheckBytes = 2 * 1024 * 1024) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size < 4096) return 0; // < 4 KB almost never > 300 meaningful lines
    const len = Math.min(st.size, maxCheckBytes);
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(len);
      const bytesRead = fs.readSync(fd, buf, 0, len, 0);
      let lines = 1;
      for (let i = 0; i < bytesRead; i += 1) {
        if (buf[i] === 0x0a) lines += 1;
      }
      if (st.size > maxCheckBytes) {
        lines = Math.round(lines * (st.size / maxCheckBytes));
      }
      return lines;
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return 0;
  }
}

export function capParallelismFlags(cmd) {
  if (typeof cmd !== 'string') return cmd;
  let out = cmd;
  out = out.replace(/(\s|^)-j\s*\$\(nproc\)/g, '$1-j4');
  out = out.replace(/(\s|^)-j\s*([5-9]|\d{2,})\b/g, '$1-j4');
  out = out.replace(/(--max-?workers)([=\s]+)([5-9]|\d{2,})\b/gi, '$1$24');
  return out;
}

function shellSingleQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

function stripQuotedContent(cmd) {
  let out = '';
  let quote = '';
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cmd.length) {
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      out += ' ';
      continue;
    }
    out += ch;
  }
  return out;
}

function extractCommandSegments(cmd) {
  const unquoted = stripQuotedContent(cmd);
  return unquoted
    .split(/(?:&&|\|\||[;\n|])+/)
    .map((seg) =>
      seg
        .trim()
        .replace(/^\(+\s*/, '')
        .replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)|(?:env|rtk|npx|command|time)\s+)+/i, '')
        .trim()
    )
    .filter(Boolean);
}

export function rewriteBuildOrBenchCommand(cmdLine) {
  if (typeof cmdLine !== 'string') return null;
  const trimmed = cmdLine.trim();
  if (!trimmed) return null;

  const capped = capParallelismFlags(trimmed);

  if (ALREADY_WRAPPED_RE.test(capped)) {
    return capped !== trimmed ? capped : null;
  }

  const segments = extractCommandSegments(capped);
  const isBench = segments.some((s) => BENCH_SEGMENT_RE.test(s));
  const isHeavyBuild = !isBench && segments.some((s) => HEAVY_BUILD_SEGMENT_RE.test(s));
  if (!isBench && !isHeavyBuild) {
    return capped !== trimmed ? capped : null;
  }

  const wrapper = isBench ? '~/.local/bin/bench-run' : '~/.local/bin/bg-build';
  const hasShellMeta = /[|><;&`\r\n$()]/.test(capped) || /^\s*[A-Za-z_][A-Za-z0-9_]*=/.test(capped);
  if (hasShellMeta) {
    return `${wrapper} bash -c ${shellSingleQuote(capped)}`;
  }
  return `${wrapper} ${capped}`;
}

export function handleReadGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const rawPath = args.Path ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
  if (typeof rawPath !== 'string' || !rawPath.trim()) return { decision: 'allow' };

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  if (isProtectedSecretPath(rawPath, cwd)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Blocked direct read of protected secret file (${path.basename(rawPath)}). ` +
        `Never read live credential files; inspect sanitized *.template files or run \`free-router status\` / \`free-router health\`.`,
    };
  }

  const hasStart = args.StartLine !== undefined && args.StartLine !== null;
  const hasEnd = args.EndLine !== undefined && args.EndLine !== null;
  const hasByteOffset = Number(args.ByteOffset ?? 0) > 0;
  if (hasByteOffset) return { decision: 'allow' };

  const resolved = resolveFilePath(rawPath, cwd);
  const base = path.basename(resolved);
  const ext = path.extname(resolved).toLowerCase();
  if (ALLOWLIST_BASENAMES.has(base) || BINARY_EXTS.has(ext)) {
    return { decision: 'allow' };
  }

  const convId = payload?.conversationId || 'default';
  const state = loadState(convId);
  const highCtx = Number(state.lastCtxTokens || 0) >= HIGH_CTX_THRESHOLD;
  const maxLines = highCtx ? HIGH_CTX_MAX_READ_LINES : MAX_UNSLICED_LINES;

  const lineCount = countLinesFast(resolved);
  let requestedLines = lineCount;
  let escapeKey = resolved;

  if (hasStart && hasEnd) {
    const start = Math.max(1, Number(args.StartLine) || 1);
    const end = Math.max(start, Number(args.EndLine) || start);
    requestedLines = end - start + 1;
    escapeKey = `${resolved}:${start}-${end}`;
  } else if (hasStart) {
    const start = Math.max(1, Number(args.StartLine) || 1);
    requestedLines = lineCount > 0 ? Math.max(0, lineCount - start + 1) : 0;
    escapeKey = `${resolved}:${start}-eof`;
  } else if (hasEnd) {
    requestedLines = Math.max(0, Number(args.EndLine) || 0);
    escapeKey = `${resolved}:1-${requestedLines}`;
  }

  if (requestedLines <= maxLines) return { decision: 'allow' };

  state.readEscapes = state.readEscapes && typeof state.readEscapes === 'object' ? state.readEscapes : {};

  // Prune expired escape entries
  for (const [k, ts] of Object.entries(state.readEscapes)) {
    if (nowMs - Number(ts) > ESCAPE_TTL_MS) delete state.readEscapes[k];
  }

  if (state.readEscapes[escapeKey]) {
    delete state.readEscapes[escapeKey];
    saveState(convId, state);
    return { decision: 'allow' };
  }

  state.readEscapes[escapeKey] = nowMs;
  if (!saveState(convId, state)) return { decision: 'allow' }; // fail-open if escape hatch cannot persist

  const isSlice = hasStart || hasEnd;
  const ctxNote = highCtx ? ` (tightened to ${maxLines}L because context >= 155K)` : '';
  const targetDesc = isSlice
    ? `Slice of ${base} requests ${requestedLines} lines (> ${maxLines}L cap${ctxNote}).`
    : `Whole-file read of ${base} has ~${lineCount} lines (> ${maxLines}L cap${ctxNote}).`;

  return {
    decision: 'deny',
    reason:
      `[rule-guard] ${targetDesc} ` +
      `Use free_analyze_files (MCP) or \`~/.local/bin/free-router analyze -i "<question>" ${rawPath}\` (returns line-numbered findings at $0 quota), ` +
      `or read a smaller StartLine..EndLine slice (<= ${Math.min(maxLines, 250)} lines). ` +
      `If you genuinely need this exact range verbatim, repeat the exact same read_file call once to override.`,
  };
}

export function handleWriteGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  if (args.Append === true) return { decision: 'allow' };

  const rawPath = args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
  const content = args.Content ?? args.CodeContent ?? args.content ?? '';
  if (typeof rawPath !== 'string' || !rawPath.trim() || typeof content !== 'string') {
    return { decision: 'allow' };
  }

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const resolved = resolveFilePath(rawPath, cwd);
  const base = path.basename(resolved);
  if (ALLOWLIST_BASENAMES.has(base) || WRITE_SKIP_PATH_RE.test(resolved.replace(/\\/g, '/'))) {
    return { decision: 'allow' };
  }

  // Only guard creation of NEW files (existing file rewrites are allowed)
  try {
    if (fs.existsSync(resolved)) return { decision: 'allow' };
  } catch {
    return { decision: 'allow' };
  }

  const lineCount = content ? content.split('\n').length : 0;
  const isDraftable = DRAFTABLE_FILE_RE.test(resolved.replace(/\\/g, '/'));
  const threshold = isDraftable ? MAX_NEW_DRAFTABLE_LINES : MAX_NEW_GENERAL_LINES;
  if (lineCount <= threshold) return { decision: 'allow' };

  const convId = payload?.conversationId || 'default';
  const state = loadState(convId);
  state.writeEscapes = state.writeEscapes && typeof state.writeEscapes === 'object' ? state.writeEscapes : {};

  for (const [k, ts] of Object.entries(state.writeEscapes)) {
    if (nowMs - Number(ts) > ESCAPE_TTL_MS) delete state.writeEscapes[k];
  }

  if (state.writeEscapes[resolved]) {
    delete state.writeEscapes[resolved];
    saveState(convId, state);
    return { decision: 'allow' };
  }

  state.writeEscapes[resolved] = nowMs;
  if (!saveState(convId, state)) return { decision: 'allow' };

  return {
    decision: 'deny',
    reason:
      `[rule-guard] Creating new file ${base} (${lineCount} lines > ${threshold}L threshold) directly with write_file is blocked on first try. ` +
      `Use Tier 0 ($0 quota): free_write_draft (MCP) or \`~/.local/bin/free-router draft -o ${rawPath} -i "<spec>" -c <ref_files...>\`. ` +
      `If this is tightly-coupled core logic or free-router failed, repeat the exact same write_file call once to override.`,
  };
}

export function handleSwarmGuard(payload) {
  const args = payload?.toolCall?.args || {};
  const action = String(args.action || '').toLowerCase();
  if (action !== 'add' && action !== 'model') return { decision: 'allow' };

  const model = String(args.model || '');
  if (model && FORBIDDEN_SWARM_MODEL_RE.test(model)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Model "${model}" violates swarm-routing policy (never use Carbon/Opus or Helium xHigh). ` +
        `Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
    };
  }

  if (action === 'add') {
    const name = String(args.name || '').toLowerCase();
    const brief = typeof args.brief === 'string' ? args.brief : '';
    if (name !== 'monitor' && brief.trim()) {
      const hasFrSyntax = /free-router\s+analyze\s+-i\b/i.test(brief);
      const hasBg = /bg-build|bench-run/i.test(brief);
      const hasCap = /140k|140,000|170k|170,000|context cap/i.test(brief);
      const cwd = typeof payload?.cwd === 'string' ? payload.cwd : '';
      let needsCg = false;
      if (cwd) {
        try {
          needsCg = fs.existsSync(path.join(cwd, '.codegraph')) && !/codegraph/i.test(brief);
        } catch {
          needsCg = false;
        }
      }
      if (!hasFrSyntax || !hasBg || !hasCap || needsCg) {
        return {
          decision: 'allow',
          overwrite: {
            brief: `${brief.trimEnd()}${SWARM_BRIEF_FOOTER}`,
          },
        };
      }
    }
  }

  return { decision: 'allow' };
}

export function handleRunCommandGuard(payload) {
  const args = payload?.toolCall?.args || {};
  const cmdKey = 'CommandLine' in args ? 'CommandLine' : 'command' in args ? 'command' : 'CommandLine';
  const cmdVal = args[cmdKey];
  if (typeof cmdVal !== 'string') return { decision: 'allow' };

  const secretDeny = checkSecretCommand(cmdVal);
  if (secretDeny) {
    return {
      decision: 'deny',
      reason: secretDeny,
    };
  }

  const rewritten = rewriteBuildOrBenchCommand(cmdVal);
  if (rewritten && rewritten !== cmdVal) {
    return {
      decision: 'allow',
      reason: '[rule-guard] Wrapped build/test/bench command for exclusive resource lock & parallelism cap.',
      overwrite: { [cmdKey]: rewritten },
    };
  }
  return { decision: 'allow' };
}

const COMPACTION_TYPES = new Set([
  'CHECKPOINT',
  'CONVERSATION_HISTORY',
  'COMPACT',
  'COMPACTION',
  'SUMMARY',
]);

function readLatestContextTokens(transcriptPath) {
  if (!transcriptPath || typeof transcriptPath !== 'string') return 0;
  try {
    const st = fs.statSync(transcriptPath);
    if (!st.isFile() || st.size === 0) return 0;
    const readSize = Math.min(st.size, 65536);
    const fd = fs.openSync(transcriptPath, 'r');
    try {
      const buf = Buffer.allocUnsafe(readSize);
      const n = fs.readSync(fd, buf, 0, readSize, st.size - readSize);
      const lines = buf.toString('utf8', 0, n).split('\n');
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        const line = lines[i].trim();
        if (!line || !line.startsWith('{')) continue;
        const hasTokens = line.includes('"input_tokens"');
        const maybeCompact =
          line.includes('CHECKPOINT') ||
          line.includes('COMPACT') ||
          line.includes('CONVERSATION_HISTORY') ||
          line.includes('SUMMARY');
        if (!hasTokens && !maybeCompact) continue;
        try {
          const obj = JSON.parse(line);
          const rawType = String(obj.type ?? obj.stepType ?? obj.step_type ?? '').toUpperCase();
          if (COMPACTION_TYPES.has(rawType)) return 0;
          if (!hasTokens) continue;
          const inp = Number(obj.input_tokens || 0);
          const cr = Number(obj.cache_read_tokens || 0);
          if (inp + cr > 0) return inp + cr;
        } catch {
          // ignore partial leading line
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return 0;
  }
  return 0;
}

export function handlePreInvocationGuard(payload) {
  const rawUserInput = typeof payload?.lastUserInput === 'string' ? payload.lastUserInput.trim() : '';
  if (/^\/compact\b/i.test(rawUserInput)) return {};

  const transcriptPath = payload?.transcriptPath || '';
  const totalCtx = readLatestContextTokens(transcriptPath);
  const convId = payload?.conversationId || transcriptPath || 'default';
  const state = loadState(convId);

  let stateDirty = false;
  if (totalCtx > 0 && state.lastCtxTokens !== totalCtx) {
    state.lastCtxTokens = totalCtx;
    stateDirty = true;
  } else if (totalCtx === 0 && (state.lastCtxTokens || 0) > 0) {
    state.lastCtxTokens = 0;
    stateDirty = true;
  }

  if (totalCtx < 140_000) {
    if ((state.lastCtxBucket || 0) > 0) {
      state.lastCtxBucket = 0;
      stateDirty = true;
    }
    if (stateDirty) saveState(convId, state);
    return {};
  }

  const bucket =
    totalCtx >= 185_000 ? 185 : totalCtx >= 170_000 ? 170 : totalCtx >= 155_000 ? 155 : 140;
  if ((state.lastCtxBucket || 0) >= bucket) {
    if (stateDirty) saveState(convId, state);
    return {};
  }

  state.lastCtxBucket = bucket;
  saveState(convId, state);

  const kLabel = `${Math.round(totalCtx / 1000)}K`;
  const urgency =
    bucket >= 170
      ? `CONTEXT CAP REACHED (${kLabel} >= 170K hard limit). Stop expanding context immediately: do NOT read new large files or dump verbose logs (read cap tightened to 150L). ` +
        `If you are a /swarm worker or subagent: do NOT run agy-guard rollover; finish your current edit/check and report back NOW. ` +
        `If you are a main session: execute AUTO-ROLLOVER NOW — (1) update <project>/HANDOFF.md (< 40 lines: Done, Current state, Next), ` +
        `(2) run \`agy-guard rollover --archive --prompt "<concise next step from HANDOFF.md, or 'Read HANDOFF.md, confirm ready in 1 line, and wait for user.' if done>"\` via run_command, ` +
        `(3) reply with the clickable \`[Ouvrir le nouveau fil](conversation://<new-id>)\` link + brief summary and STOP (no further tool calls). If rollover fails, tell the user to run /compact.`
      : bucket >= 155
        ? `Context is at ${kLabel} / 170K (read cap tightened to 150L). Offload analysis/new files to free-router, stop exploratory reads, and wrap up this milestone before 170K.`
        : `Context is approaching the 170K hard limit (${kLabel} / 170K). Use \`free-router analyze -i "<q>" <files>\` / \`free-router draft\` instead of large reads/writes, bound outputs, and plan to wrap up before 170K.`;

  return {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: `[rule-guard] ${urgency}`,
        },
      },
    ],
  };
}

function main() {
  const mode = process.argv[2] || '';
  const failOpen = mode === 'PreToolUse' ? { decision: 'allow' } : {};
  try {
    const raw = readStdin();
    if (!raw || !raw.trim()) {
      process.stdout.write(JSON.stringify(failOpen));
      return;
    }
    const payload = JSON.parse(raw);
    const eventName = mode || payload.hookEventName || '';

    if (eventName === 'PreInvocation') {
      process.stdout.write(JSON.stringify(handlePreInvocationGuard(payload)));
      return;
    }

    if (eventName === 'PreToolUse') {
      const toolName = String(payload?.toolCall?.name || '').toLowerCase();
      let res = { decision: 'allow' };
      if (toolName === 'read_file' || toolName === 'view_file') {
        res = handleReadGuard(payload);
      } else if (toolName === 'write_file' || toolName === 'write_to_file') {
        res = handleWriteGuard(payload);
      } else if (toolName === 'run_command') {
        res = handleRunCommandGuard(payload);
      } else if (toolName === 'swarm') {
        res = handleSwarmGuard(payload);
      }
      process.stdout.write(JSON.stringify(res));
      return;
    }

    process.stdout.write(JSON.stringify(failOpen));
  } catch {
    process.stdout.write(JSON.stringify(failOpen));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
