#!/usr/bin/env node
// Deterministic rule-enforcement hook for Antigravity (PreToolUse + PreInvocation).
// Strictly fail-open (< 30 ms). Enforces:
//   1. PreToolUse(read_file|view_file): blocks unsliced whole-file reads > 300 lines
//      (redirecting to free-router analyze or StartLine..EndLine), with 1-retry escape hatch.
//   2. PreToolUse(run_command): auto-wraps unwrapped heavy build/test/lint commands with
//      ~/.local/bin/bg-build (or bench-run for benchmarks) and caps -j / --maxWorkers > 4.
//   3. PreToolUse(swarm): auto-appends mandatory rule footer (free-router, codegraph,
//      bg-build/bench-run, 140K cap) to non-monitor worker briefs; blocks forbidden models.
//   4. PreInvocation: injects a model-visible context warning at 125K / 140K / 160K so
//      autonomous swarm workers wrap up instead of drifting past 140K.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_UNSLICED_LINES = 300;
const ESCAPE_TTL_MS = 3 * 60 * 1000;
const STATE_DIR = path.join(os.tmpdir(), `agy-rule-guard-${process.getuid?.() ?? 'user'}`);

const ALLOWLIST_BASENAMES = new Set([
  'SKILL.md',
  'GEMINI.md',
  'HANDOFF.md',
  'AGENTS.md',
  'CLAUDE.md',
]);

const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp', '.avif',
  '.pdf', '.mp3', '.wav', '.ogg', '.mp4', '.webm', '.mov', '.mkv',
  '.zip', '.tar', '.gz', '.zst', '.wasm', '.so', '.dylib', '.dll', '.exe',
]);

const FORBIDDEN_SWARM_MODEL_RE = /\b(carbon|opus)\b|helium.*xhigh|xhigh.*helium/i;

const BENCH_SEGMENT_RE = /^(?:(?:[\w./-]*\/)?vitest\b[^\n]*\bbench\b|cargo\s+bench\b|pytest\b[^\n]*--benchmark|go\s+test\b[^\n]*-bench\b|hyperfine\b)/i;

const HEAVY_BUILD_SEGMENT_RE = /^(?:(?:[\w./-]*\/)?(?:vitest|jest|pytest|tsdown|tsc|gradle|gradlew|ninja|oxlint|jscpd|esbuild|rollup|webpack|turbo)\b|cargo\s+(?:build|test|clippy|check)\b|cmake\s+--build\b|make(?:\s+|$)|vite\s+build\b|(?:pnpm|npm|yarn|bun)\s+(?:run\s+)?(?:build(?::[\w-]+)?|test(?::[\w-]+)?|check(?::[\w-]+)?|lint(?::[\w-]+)?|typecheck(?::[\w-]+)?|bundle(?::[\w-]+)?|duplication|--filter\b[^\n]*\b(?:build|test|bundle|check|lint)\b)|go\s+(?:build|test)\b)/i;

const ALREADY_WRAPPED_RE = /(?:^|[\s;&|(])(?:~\/\.local\/bin\/|\/home\/[^/\s]+\/\.local\/bin\/)?(?:bg-build|bench-run)\b|BG_BUILD_DISABLE=1|BENCH_RUN_NO_LOCK=1/;

const SWARM_BRIEF_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  '- Tier 0 (`~/.local/bin/free-router`, $0 quota): use `free-router analyze` instead of whole `read_file` on >300L files/logs; `free-router draft` for new standalone files >60L. Use `codegraph explore "<query>"` first if `.codegraph/` exists.\n' +
  '- Builds/tests/benchmarks: wrap builds/tests/linters with `~/.local/bin/bg-build` (cap `-j4`/`--maxWorkers=4`; serialized via lock) and benchmarks with `~/.local/bin/bench-run`.\n' +
  '- Context cap: stay < 140K tokens (slice files, bound outputs); wrap up and post if nearing 125K.';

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
  return path.isAbsolute(rawPath) ? path.normalize(rawPath) : path.resolve(cwd || process.cwd(), rawPath);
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

  const hasStart = args.StartLine !== undefined && args.StartLine !== null;
  const hasEnd = args.EndLine !== undefined && args.EndLine !== null;
  const hasByteOffset = Number(args.ByteOffset ?? 0) > 0;
  if (hasStart || hasEnd || hasByteOffset) return { decision: 'allow' };

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const resolved = resolveFilePath(rawPath, cwd);
  const base = path.basename(resolved);
  const ext = path.extname(resolved).toLowerCase();
  if (ALLOWLIST_BASENAMES.has(base) || BINARY_EXTS.has(ext)) {
    return { decision: 'allow' };
  }

  const lineCount = countLinesFast(resolved);
  if (lineCount <= MAX_UNSLICED_LINES) return { decision: 'allow' };

  const convId = payload?.conversationId || 'default';
  const state = loadState(convId);
  state.readEscapes = state.readEscapes && typeof state.readEscapes === 'object' ? state.readEscapes : {};

  // Prune expired escape entries
  for (const [k, ts] of Object.entries(state.readEscapes)) {
    if (nowMs - Number(ts) > ESCAPE_TTL_MS) delete state.readEscapes[k];
  }

  if (state.readEscapes[resolved]) {
    delete state.readEscapes[resolved];
    saveState(convId, state);
    return { decision: 'allow' };
  }

  state.readEscapes[resolved] = nowMs;
  if (!saveState(convId, state)) return { decision: 'allow' }; // fail-open if escape hatch cannot persist

  return {
    decision: 'deny',
    reason:
      `[rule-guard] Whole-file read blocked: ${base} has ~${lineCount} lines (> ${MAX_UNSLICED_LINES}L cap). ` +
      `Use free_analyze_files (or \`~/.local/bin/free-router analyze\` in /swarm) to map/triage large files & logs, ` +
      `or call read_file with explicit StartLine..EndLine (<= 250 lines). ` +
      `If you genuinely need the full file verbatim, repeat the exact same read_file call once to override.`,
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
      const hasFr = /free-router/i.test(brief);
      const hasBg = /bg-build|bench-run/i.test(brief);
      const hasCap = /140k|140,000|context cap/i.test(brief);
      if (!hasFr || !hasBg || !hasCap) {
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
        if (!line || !line.startsWith('{') || !line.includes('"input_tokens"')) continue;
        try {
          const obj = JSON.parse(line);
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
  const transcriptPath = payload?.transcriptPath || '';
  const totalCtx = readLatestContextTokens(transcriptPath);
  const convId = payload?.conversationId || transcriptPath || 'default';
  const state = loadState(convId);

  if (totalCtx < 125_000) {
    if ((state.lastCtxBucket || 0) > 0) {
      state.lastCtxBucket = 0;
      saveState(convId, state);
    }
    return {};
  }

  const bucket = totalCtx >= 160_000 ? 160 : totalCtx >= 140_000 ? 140 : 125;
  if ((state.lastCtxBucket || 0) >= bucket) return {};

  state.lastCtxBucket = bucket;
  saveState(convId, state);

  const kLabel = `${Math.round(totalCtx / 1000)}K`;
  const urgency =
    bucket >= 140
      ? `CONTEXT CAP REACHED (${kLabel} >= 140K hard limit). Stop expanding context immediately: do NOT read new large files or dump verbose logs. If you are a /swarm worker, finish your current edit/check and post your final summary to the board now. If you are a main session, update HANDOFF.md (< 40 lines) and tell the user to run /compact or agy-guard rollover.`
      : `Context is approaching the 140K hard limit (${kLabel} / 140K). Avoid reading large files (use free-router analyze or small slices), bound command outputs, and wrap up this milestone cleanly before hitting 140K.`;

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
