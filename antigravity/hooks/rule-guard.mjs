#!/usr/bin/env node
// Deterministic rule-enforcement hook for Antigravity (PreToolUse + PreInvocation).
// Strictly fail-open (< 30 ms). Enforces:
//   1. PreToolUse(call_mcp_tool): records free-router (analyze/draft/agent) & codegraph usage in session state.
//   2. PreToolUse(read_file|view_file): hard-blocks protected secret files (no escape hatch);
//      enforces free_analyze_files for unanalyzed files > 250 lines (single-read > 200L, cumulative > 220L,
//      or >= 3 distinct > 250L files in 10m without free-router), with exact copy-paste MCP syntax.
//   3. PreToolUse(write_file|write_to_file): blocks creating new files > 60L (draftable) / > 100L (general);
//      for large new files > 180L requires attempting free_write_draft / free-router draft first (no lazy 2x repeat).
//   4. PreToolUse(run_command): hard-blocks secret reads/env dumps; tracks free-router/codegraph CLI calls;
//      blocks repeated repo-wide rg/grep when .codegraph/codegraph.db exists and codegraph_explore wasn't used;
//      auto-wraps heavy builds/tests/benchmarks with bg-build / bench-run and caps -j / --maxWorkers > 4.
//   5. PreToolUse(swarm): auto-appends mandatory rule footer to worker briefs; blocks forbidden models.
//   6. PreInvocation: tracks latest context size and injects warnings at 140K / 155K / 170K / 185K.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const LARGE_FILE_MIN_LINES = 250;
const MAX_UNANALYZED_SINGLE_LINES = 200;
const MAX_UNANALYZED_CUMULATIVE_LINES = 220;
const MAX_ANALYZED_SINGLE_LINES = 300;
const HIGH_CTX_MAX_READ_LINES = 140;
const HIGH_CTX_CUMULATIVE_LINES = 160;
const HIGH_CTX_THRESHOLD = 155_000;
const MULTI_FILE_WINDOW_MS = 10 * 60 * 1000;
const MULTI_FILE_MIN_SLICE = 80;
const MULTI_FILE_MAX_COUNT = 2;
const ANALYZED_TTL_MS = 30 * 60 * 1000;
const MAX_NEW_DRAFTABLE_LINES = 60;
const MAX_NEW_GENERAL_LINES = 100;
const HARD_DRAFT_LINES = 180;
const DRAFT_ATTEMPT_TTL_MS = 10 * 60 * 1000;
const CODEGRAPH_TTL_MS = 20 * 60 * 1000;
const CODEGRAPH_RG_MAX_WITHOUT_CALL = 1;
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

const HOME_PREFIX_PATTERN = `(?:~|\\x24HOME|\\x24\\{HOME\\}|${escapeRegExp(HOME_DIR)})`;
const FREE_ROUTER_BIN = path.join(HOME_DIR, '.local', 'bin', 'free-router');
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
  '  • Analyze >250L files/logs BEFORE reading (returns line-numbered findings): `~/.local/bin/free-router analyze -i "<question>" <file1> [file2...]`\n' +
  '  • Draft new standalone files >60L (tests/docs/scripts/boilerplate; required >180L): `~/.local/bin/free-router draft -o <out_path> -i "<spec>" -c <ref1> [ref2...]`\n' +
  '- CodeGraph: run `codegraph explore "<query>"` BEFORE grep/find/read_file whenever `.codegraph/` exists.\n' +
  '- Builds/tests/benchmarks: wrap builds/tests/linters with `~/.local/bin/bg-build` (cap `-j4`/`--maxWorkers=4`; serialized via lock) and benchmarks with `~/.local/bin/bench-run`.\n' +
  '- Context cap: stay < 170K tokens (analyze first, then targeted slices <= 150L; do NOT split unanalyzed files into multiple slices); wrap up and post if nearing 140K.';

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
    if (!st.isFile() || st.size < 2048) return 0; // < 2 KB rarely > 250 meaningful lines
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

function hasFreeRouterInstalled() {
  try {
    return fs.existsSync(FREE_ROUTER_BIN);
  } catch {
    return false;
  }
}

function parseMaybeJson(val) {
  if (val && typeof val === 'object') return val;
  if (typeof val !== 'string') return {};
  try {
    const parsed = JSON.parse(val);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function mergeLineRanges(ranges) {
  if (!Array.isArray(ranges) || ranges.length === 0) return [];
  const sorted = ranges
    .map((r) => [Math.max(1, Number(r[0]) || 1), Math.max(1, Number(r[1]) || 1)])
    .map(([a, b]) => (a <= b ? [a, b] : [b, a]))
    .sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const merged = [sorted[0]];
  for (let i = 1; i < sorted.length; i += 1) {
    const prev = merged[merged.length - 1];
    const curr = sorted[i];
    if (curr[0] <= prev[1] + 1) {
      prev[1] = Math.max(prev[1], curr[1]);
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

function countUniqueLines(ranges) {
  return mergeLineRanges(ranges).reduce((acc, [a, b]) => acc + (b - a + 1), 0);
}

function pruneTimestampMap(map, nowMs, ttlMs) {
  if (!map || typeof map !== 'object') return {};
  for (const [k, v] of Object.entries(map)) {
    const ts = typeof v === 'number' ? v : Number(v?.ts || 0);
    if (!ts || nowMs - ts > ttlMs) delete map[k];
  }
  return map;
}

function findCodegraphRepoRoot(startDir) {
  if (!startDir || typeof startDir !== 'string') return null;
  let dir = path.resolve(startDir);
  const homeNorm = path.normalize(HOME_DIR);
  for (let depth = 0; depth < 8; depth += 1) {
    try {
      if (fs.existsSync(path.join(dir, '.codegraph', 'codegraph.db'))) return dir;
      if (fs.existsSync(path.join(dir, '.git'))) return null;
    } catch {
      return null;
    }
    if (dir === homeNorm || dir === path.dirname(dir)) return null;
    dir = path.dirname(dir);
  }
  return null;
}

function tokenizeSimpleShell(seg) {
  const out = [];
  const re = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(seg)) !== null) {
    out.push(m[1] ?? m[2] ?? m[3] ?? '');
  }
  return out;
}

function isRepoWideSearchCommand(cmdVal, cwd, repoRoot) {
  if (typeof cmdVal !== 'string' || !cmdVal.trim()) return false;
  const chains = cmdVal.split(/(?:&&|\|\||[;\n])+/).map((s) => s.trim()).filter(Boolean);
  for (const chain of chains) {
    // Only inspect the source command of a pipeline (ignore downstream `git diff | rg ...`)
    const firstPipe = chain.split('|')[0].trim().replace(/^\(+\s*/, '');
    const stripped = firstPipe
      .replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+)+)/, '')
      .replace(/^(?:(?:env|rtk|command|time)\s+)+/, '')
      .trim();
    const tokens = tokenizeSimpleShell(stripped);
    if (tokens.length === 0) continue;
    const bin = path.basename(tokens[0]);
    if (bin !== 'rg' && bin !== 'grep' && bin !== 'egrep' && bin !== 'fgrep') continue;

    // Parse flags to locate positional args (pattern + optional paths)
    const valueFlags = new Set([
      '-e', '--regexp', '-f', '--file', '-g', '--glob', '--iglob', '-t', '--type', '-T', '--type-not',
      '-A', '-B', '-C', '-m', '--max-count', '--max-depth', '--include', '--exclude', '--exclude-dir',
    ]);
    let hasExplicitPattern = false;
    const positionals = [];
    let afterDoubleDash = false;
    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true;
        continue;
      }
      if (!afterDoubleDash && tok.startsWith('-')) {
        if (tok === '-e' || tok === '--regexp' || tok === '-f' || tok === '--file') hasExplicitPattern = true;
        if (tok.startsWith('-e=') || tok.startsWith('--regexp=')) hasExplicitPattern = true;
        if (tok === '--files') return false;
        if (valueFlags.has(tok) && i + 1 < tokens.length) i += 1;
        continue;
      }
      positionals.push(tok);
    }

    const pathArgs = hasExplicitPattern ? positionals : positionals.slice(1);
    if (pathArgs.length === 0) return true; // searches whole cwd

    // If every explicit path arg is an existing regular file or outside repoRoot, skip
    let anyRepoDir = false;
    for (const rawTarget of pathArgs) {
      const resolved = resolveFilePath(rawTarget, cwd);
      const insideRepo = resolved === repoRoot || resolved.startsWith(`${repoRoot}${path.sep}`);
      if (!insideRepo) continue;
      try {
        const st = fs.statSync(resolved);
        if (st.isDirectory()) {
          anyRepoDir = true;
          break;
        }
      } catch {
        // glob or missing path inside repo -> treat as exploratory
        anyRepoDir = true;
        break;
      }
    }
    if (anyRepoDir) return true;
  }
  return false;
}

export function handleMcpToolTracker(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const serverName = String(args.ServerName ?? args.serverName ?? args.server ?? '').toLowerCase();
  const toolName = String(args.ToolName ?? args.toolName ?? args.tool ?? '').toLowerCase();
  if (!serverName) return { decision: 'allow' };

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const convId = payload?.conversationId || 'default';
  const toolArgs = parseMaybeJson(args.Arguments ?? args.arguments);

  if (serverName === 'free-router') {
    const state = loadState(convId);
    if (toolName === 'free_analyze_files') {
      state.lastFreeAnalyzeAt = nowMs;
      state.analyzedFiles = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
      state.fileReadRanges = state.fileReadRanges && typeof state.fileReadRanges === 'object' ? state.fileReadRanges : {};
      state.recentLargeReads = {};
      const paths = Array.isArray(toolArgs.paths) ? toolArgs.paths : [];
      for (const p of paths) {
        if (typeof p === 'string' && p.trim()) {
          const res = resolveFilePath(p, cwd);
          state.analyzedFiles[res] = nowMs;
          delete state.fileReadRanges[res];
        }
      }
      saveState(convId, state);
    } else if (toolName === 'free_write_draft') {
      state.lastFreeDraftAt = nowMs;
      state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
      if (typeof toolArgs.output_path === 'string' && toolArgs.output_path.trim()) {
        state.draftedFiles[resolveFilePath(toolArgs.output_path, cwd)] = nowMs;
      }
      saveState(convId, state);
    } else if (toolName === 'free_agent_task') {
      state.lastFreeAgentAt = nowMs;
      saveState(convId, state);
    }
  } else if (serverName === 'codegraph') {
    const state = loadState(convId);
    state.lastCodegraphAt = nowMs;
    state.rgWithoutCodegraph = {};
    saveState(convId, state);
  }

  return { decision: 'allow' };
}

function recordCliToolUsage(cmdVal, cwd, convId, nowMs) {
  if (typeof cmdVal !== 'string' || !cmdVal.trim()) return;
  const hasFrAnalyze = /(?:^|[\s;|&(])(?:[^\s;|&]*\/)?free-router\s+analyze\b/.test(cmdVal);
  const hasFrDraft = /(?:^|[\s;|&(])(?:[^\s;|&]*\/)?free-router\s+draft\b/.test(cmdVal);
  const hasFrAgent = /(?:^|[\s;|&(])(?:[^\s;|&]*\/)?free-router\s+agent\b/.test(cmdVal);
  const hasCgExplore = /(?:^|[\s;|&(])(?:[^\s;|&]*\/)?codegraph\s+explore\b/.test(cmdVal);
  if (!hasFrAnalyze && !hasFrDraft && !hasFrAgent && !hasCgExplore) return;

  const state = loadState(convId);
  if (hasFrAnalyze) {
    state.lastFreeAnalyzeAt = nowMs;
    state.analyzedFiles = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
    state.fileReadRanges = state.fileReadRanges && typeof state.fileReadRanges === 'object' ? state.fileReadRanges : {};
    state.recentLargeReads = {};
    for (const tok of tokenizeSimpleShell(cmdVal)) {
      if (!tok || tok.startsWith('-')) continue;
      const res = resolveFilePath(tok, cwd);
      try {
        if (fs.existsSync(res) && fs.statSync(res).isFile()) {
          state.analyzedFiles[res] = nowMs;
          delete state.fileReadRanges[res];
        }
      } catch {
        // ignore
      }
    }
  }
  if (hasFrDraft) {
    state.lastFreeDraftAt = nowMs;
    state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
    const tokens = tokenizeSimpleShell(cmdVal);
    for (let i = 0; i < tokens.length - 1; i += 1) {
      if (tokens[i] === '-o' || tokens[i] === '--output') {
        state.draftedFiles[resolveFilePath(tokens[i + 1], cwd)] = nowMs;
        break;
      }
    }
  }
  if (hasFrAgent) {
    state.lastFreeAgentAt = nowMs;
  }
  if (hasCgExplore) {
    state.lastCodegraphAt = nowMs;
    state.rgWithoutCodegraph = {};
  }
  saveState(convId, state);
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

  const lineCount = countLinesFast(resolved);
  const isLargeFile = lineCount > LARGE_FILE_MIN_LINES;

  let start = 1;
  let end = Math.max(1, lineCount || 1);
  let requestedLines = lineCount;
  let escapeKey = resolved;

  if (hasStart && hasEnd) {
    start = Math.max(1, Number(args.StartLine) || 1);
    end = Math.max(start, Number(args.EndLine) || start);
    requestedLines = end - start + 1;
    escapeKey = `${resolved}:${start}-${end}`;
  } else if (hasStart) {
    start = Math.max(1, Number(args.StartLine) || 1);
    end = Math.max(start, lineCount || start);
    requestedLines = lineCount > 0 ? Math.max(0, lineCount - start + 1) : 0;
    escapeKey = `${resolved}:${start}-eof`;
  } else if (hasEnd) {
    start = 1;
    end = Math.max(1, Number(args.EndLine) || 1);
    requestedLines = end;
    escapeKey = `${resolved}:1-${requestedLines}`;
  }

  // Small files (<= 250L) and small slices when file isn't large pass immediately
  if (!isLargeFile && requestedLines <= MAX_ANALYZED_SINGLE_LINES) {
    return { decision: 'allow' };
  }

  const convId = payload?.conversationId || 'default';
  const state = loadState(convId);
  const highCtx = Number(state.lastCtxTokens || 0) >= HIGH_CTX_THRESHOLD;
  const ctxNote = highCtx ? ' (tightened because context >= 155K)' : '';

  state.analyzedFiles = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
  state.fileReadRanges = pruneTimestampMap(state.fileReadRanges, nowMs, ANALYZED_TTL_MS);
  state.recentLargeReads = pruneTimestampMap(state.recentLargeReads, nowMs, MULTI_FILE_WINDOW_MS);
  state.readEscapes = pruneTimestampMap(state.readEscapes, nowMs, ESCAPE_TTL_MS);

  const wasAnalyzed = Boolean(state.analyzedFiles[resolved]);
  const singleCap = highCtx
    ? HIGH_CTX_MAX_READ_LINES
    : wasAnalyzed
      ? MAX_ANALYZED_SINGLE_LINES
      : MAX_UNANALYZED_SINGLE_LINES;
  const cumulativeCap = highCtx ? HIGH_CTX_CUMULATIVE_LINES : MAX_UNANALYZED_CUMULATIVE_LINES;

  const existingEntry = state.fileReadRanges[resolved];
  const existingRanges = Array.isArray(existingEntry?.ranges) ? existingEntry.ranges : [];
  const existingLines = countUniqueLines(existingRanges);
  const projectedRanges = mergeLineRanges([...existingRanges, [start, end]]);
  const projectedLines = countUniqueLines(projectedRanges);

  const recordAllowedRead = () => {
    if (isLargeFile) {
      state.fileReadRanges[resolved] = { ts: nowMs, ranges: projectedRanges };
      if (!wasAnalyzed && requestedLines > MULTI_FILE_MIN_SLICE) {
        state.recentLargeReads[resolved] = nowMs;
      }
      saveState(convId, state);
    }
  };

  let denyKind = null;
  let targetDesc = '';
  let suggestPaths = [resolved];

  if (requestedLines > singleCap) {
    denyKind = 'single';
    const isSlice = hasStart || hasEnd;
    targetDesc = isSlice
      ? `Slice of ${base} (${lineCount || '?'}L file) requests ${requestedLines} lines (> ${singleCap}L cap${ctxNote}).`
      : `Whole-file read of ${base} has ~${lineCount} lines (> ${singleCap}L cap${ctxNote}).`;
  } else if (isLargeFile && !wasAnalyzed && projectedLines > cumulativeCap && existingLines > 0) {
    denyKind = 'cumulative';
    targetDesc =
      `Cumulative reads on unanalyzed ${base} (~${lineCount}L) would reach ${projectedLines} lines ` +
      `(already read ${existingLines}L; cap ${cumulativeCap}L${ctxNote}). Do NOT split large files into multiple read_file slices.`;
  } else if (
    isLargeFile &&
    !wasAnalyzed &&
    requestedLines > MULTI_FILE_MIN_SLICE &&
    !state.recentLargeReads[resolved]
  ) {
    const recentOtherFiles = Object.keys(state.recentLargeReads).filter((p) => p !== resolved);
    const recentFreeAnalyze =
      Number(state.lastFreeAnalyzeAt || 0) > 0 && nowMs - Number(state.lastFreeAnalyzeAt) <= MULTI_FILE_WINDOW_MS;
    if (!recentFreeAnalyze && recentOtherFiles.length >= MULTI_FILE_MAX_COUNT) {
      denyKind = 'multi';
      suggestPaths = [...recentOtherFiles.slice(-3), resolved];
      targetDesc =
        `Reading ${recentOtherFiles.length + 1} distinct large files (> ${LARGE_FILE_MIN_LINES}L) within 10m ` +
        `without calling free_analyze_files.`;
    }
  }

  if (!denyKind) {
    recordAllowedRead();
    return { decision: 'allow' };
  }

  // Escape hatch: 1 exact repeat allowed (so fallback works if free-router fails or verbatim edit is strictly needed)
  if (state.readEscapes[escapeKey]) {
    delete state.readEscapes[escapeKey];
    recordAllowedRead();
    saveState(convId, state);
    return { decision: 'allow' };
  }

  state.readEscapes[escapeKey] = nowMs;
  if (!saveState(convId, state)) return { decision: 'allow' }; // fail-open if escape hatch cannot persist

  const pathsJson = JSON.stringify(suggestPaths);
  const cliPaths = suggestPaths.map((p) => JSON.stringify(p)).join(' ');

  return {
    decision: 'deny',
    reason:
      `[rule-guard] ${targetDesc} ` +
      `Call Tier 0 ($0 quota) FIRST (no schema read needed): ` +
      `call_mcp_tool(ServerName="free-router", ToolName="free_analyze_files", Arguments={"paths": ${pathsJson}, "instruction": "<what you need, asking for exact line numbers>"}) ` +
      `— or in /swarm: \`~/.local/bin/free-router analyze -i "<question>" ${cliPaths}\`. ` +
      `After free_analyze_files runs, targeted read_file slices for editing unlock automatically. ` +
      `Do NOT bypass by slicing into smaller chunks. Only if free-router failed or exact verbatim lines are strictly needed for an immediate edit, repeat this exact call once to override.`,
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
  state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
  state.writeEscapes = pruneTimestampMap(state.writeEscapes, nowMs, ESCAPE_TTL_MS);

  // If free_write_draft / free-router draft was already attempted for this file (or within 3 min), allow fallback immediately
  const attemptedThisFile = Boolean(state.draftedFiles[resolved]);
  const recentDraftAttempt =
    Number(state.lastFreeDraftAt || 0) > 0 && nowMs - Number(state.lastFreeDraftAt) <= ESCAPE_TTL_MS;
  if (attemptedThisFile || recentDraftAttempt) {
    return { decision: 'allow' };
  }

  const mcpCall =
    `call_mcp_tool(ServerName="free-router", ToolName="free_write_draft", ` +
    `Arguments={"output_path": ${JSON.stringify(resolved)}, "instruction": "<detailed spec>", "context_paths": []})`;
  const cliCall = `\`~/.local/bin/free-router draft -o ${JSON.stringify(resolved)} -i "<spec>" -c <refs>\``;

  // For huge new files (> 180L), require an actual free_write_draft attempt first (prevents 2x Neon output burn)
  if (lineCount > HARD_DRAFT_LINES && hasFreeRouterInstalled()) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Blocked creating large new file ${base} (${lineCount} lines > ${HARD_DRAFT_LINES}L) directly with write_file. ` +
        `Try Tier 0 ($0 quota) FIRST: ${mcpCall} — or in /swarm: ${cliCall}. ` +
        `Direct write_file unlocks automatically if free_write_draft fails or needs fallback (repeating write_file without trying free_write_draft will stay blocked).`,
    };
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
      `Use Tier 0 ($0 quota): ${mcpCall} — or in /swarm: ${cliCall}. ` +
      `Only if tightly-coupled core logic or free-router failed, repeat this exact write_file call once to override.`,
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

export function handleRunCommandGuard(payload, nowMs = Date.now()) {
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

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const convId = payload?.conversationId || 'default';
  recordCliToolUsage(cmdVal, cwd, convId, nowMs);

  // Enforce codegraph_explore before repeated repo-wide rg/grep when .codegraph/codegraph.db exists
  const repoRoot = findCodegraphRepoRoot(cwd);
  if (repoRoot && isRepoWideSearchCommand(cmdVal, cwd, repoRoot)) {
    const state = loadState(convId);
    const recentCodegraph =
      Number(state.lastCodegraphAt || 0) > 0 && nowMs - Number(state.lastCodegraphAt) <= CODEGRAPH_TTL_MS;
    if (!recentCodegraph) {
      state.rgWithoutCodegraph = pruneTimestampMap(state.rgWithoutCodegraph, nowMs, CODEGRAPH_TTL_MS);
      state.rgEscapes = pruneTimestampMap(state.rgEscapes, nowMs, ESCAPE_TTL_MS);
      const escapeKey = `${repoRoot}:${cmdVal.trim()}`;
      if (state.rgEscapes[escapeKey]) {
        delete state.rgEscapes[escapeKey];
        saveState(convId, state);
      } else {
        const prevCount = Number(state.rgWithoutCodegraph[repoRoot]?.count || 0);
        const nextCount = prevCount + 1;
        state.rgWithoutCodegraph[repoRoot] = { ts: nowMs, count: nextCount };
        if (nextCount > CODEGRAPH_RG_MAX_WITHOUT_CALL) {
          state.rgEscapes[escapeKey] = nowMs;
          if (saveState(convId, state)) {
            return {
              decision: 'deny',
              reason:
                `[rule-guard] Repo ${path.basename(repoRoot)} has .codegraph/codegraph.db, and you ran ${nextCount} repo-wide rg/grep searches without calling codegraph_explore. ` +
                `Call MCP first (no schema read needed): call_mcp_tool(ServerName="codegraph", ToolName="codegraph_explore", Arguments={"query": "<symbols or question>", "projectPath": ${JSON.stringify(repoRoot)}}) ` +
                `— or in /swarm: \`codegraph explore "<query>"\`. ` +
                `Only if you strictly need a literal regex grep, repeat this exact command once to override.`,
            };
          }
        } else {
          saveState(convId, state);
        }
      }
    }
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
      if (toolName === 'call_mcp_tool') {
        res = handleMcpToolTracker(payload);
      } else if (toolName === 'read_file' || toolName === 'view_file') {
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
