#!/usr/bin/env node
// Deterministic, non-bypassable rule-enforcement hook for Antigravity
// (PreInvocation + PreToolUse + PostToolUse). Fail-open on unexpected hook errors (< 30 ms);
// fail-closed (deny) on secret protections and contended session-lock safety boundaries.
// Enforces:
//   1. PreToolUse(call_mcp_tool): validates & records free-router (analyze/draft/agent) & codegraph usage.
//   2. PostToolUse(call_mcp_tool|run_command): tracks genuine free-router errors to unlock safe fallback.
//   3. PreToolUse(read_file|view_file): hard-blocks protected secrets; enforces free_analyze_files for
//      files > 180L (single > 120L, cumulative > 150L unanalyzed; <= 160L / 350L analyzed; <= 110L at >= 185K),
//      >= 2 files > 120L in 10m, 3+ consecutive reads across >= 2 distinct files, large command/test/diff
//      logs, and ByteOffset bypasses with NO blind 2x repeat escape hatch when free-router is installed.
//   4. PreToolUse(write_file|write_to_file|edit_file|...): hard-blocks secret writes; enforces
//      free_write_draft for new files > 45L (draftable) / > 75L (general), test-file edits > 45L, and
//      free_agent_task / CLI agent for bulk edits (>= 3 files & >= 100L, or >= 4 files & >= 80L; capped
//      at 2 per-edit surgical overrides, no 15m blanket bypass), with NO Append/stub/global bypasses.
//   5. PreToolUse(run_command): blocks secret reads/env dumps; blocks shell read/write bypasses of
//      free-router (cat/head/tail/sed/awk/jq/rtk read/heredocs/inline scripts/large git diff/show);
//      asks on git push --force; verifies CLI free-router/codegraph usage; enforces codegraph before
//      repeated repo-wide search; auto-wraps heavy builds/tests/benchmarks and caps parallelism at 4.
//   6. PreToolUse(swarm|invoke_subagent): blocks Carbon/Opus/Helium-xHigh (and Neon-xHigh on /swarm workers);
//      blocks parallel inherit; auto-appends mandatory rule footer to swarm & subagent briefs.
//   7. PreInvocation: tracks latest context size and injects warnings at 170K / 185K / 200K / 230K.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';

const _require = createRequire(import.meta.url);
let _fastSyntaxMod = null;
function getFastSyntaxMod() {
  if (!_fastSyntaxMod) _fastSyntaxMod = _require('./fast-syntax-check.mjs');
  return _fastSyntaxMod;
}
const FAST_SYNTAX_TOOLS = new Set([
  'edit_file',
  'write_file',
  'replace_file_content',
  'multi_replace_file_content',
  'write_to_file',
]);
const FAST_SYNTAX_EXTS = new Set(['.json', '.py', '.js', '.mjs', '.cjs', '.sh', '.bash']);
let _shellMod = null;
function getShellMod() {
  if (!_shellMod) _shellMod = _require('./rule-guard-shell.mjs');
  return _shellMod;
}

const HOME_DIR = os.homedir();
const FREE_ROUTER_BIN = path.join(HOME_DIR, '.local', 'bin', 'free-router');
const LARGE_DIFF_MIN_LINES = 150;
const ALLOWLIST_BASENAMES = new Set(['HANDOFF.md', 'GEMINI.md']);
const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.webp', '.gif', '.bmp', '.ico', '.pdf', '.zip', '.gz', '.tar', '.7z',
  '.mp4', '.webm', '.mp3', '.wav', '.ogg', '.flac', '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.so', '.dll', '.exe', '.dylib', '.bin', '.wasm', '.pyc', '.class', '.o', '.a', '.db', '.sqlite',
  '.sqlite3', '.lockb',
]);
const DRAFTABLE_FILE_RE = /(?:^|\/)(?:tests?|__tests__|spec|specs|docs?|scripts?)\/|(?:^|\/)(?:test_[^/]+|[^/]+_(?:test|spec)\.[^/]+|[^/]+\.(?:test|spec)\.[^/]+|[^/]+\.(?:md|mdx|rst|txt|sh|bash|zsh))$/i;
const WRITE_SKIP_PATH_RE = /(?:^|\/)(?:\.git\/|\.gemini\/antigravity\/brain\/|node_modules\/|dist\/|build\/|target\/)/;

const capParallelismFlags = (...a) => getShellMod().capParallelismFlags(...a);
const checkCircuitBreakerCommand = (...a) => getShellMod().checkCircuitBreakerCommand(...a);
const checkDestructiveCommand = (...a) => getShellMod().checkDestructiveCommand(...a);
const checkForcePushCommand = (...a) => getShellMod().checkForcePushCommand(...a);
const checkSecretCommand = (...a) => getShellMod().checkSecretCommand(...a);
const countLinesFast = (...a) => getShellMod().countLinesFast(...a);
const extractStandaloneFreeRouterTargets = (...a) => getShellMod().extractStandaloneFreeRouterTargets(...a);
const extractVerifiedCliToolUsage = (...a) => getShellMod().extractVerifiedCliToolUsage(...a);
const inspectShellLargeDiffBypass = (...a) => getShellMod().inspectShellLargeDiffBypass(...a);
const inspectShellReadBypass = (...a) => getShellMod().inspectShellReadBypass(...a);
const inspectShellWriteBypass = (...a) => getShellMod().inspectShellWriteBypass(...a);
const isBenignExitOneCommand = (...a) => getShellMod().isBenignExitOneCommand(...a);
const isCircuitBreakerPath = (...a) => getShellMod().isCircuitBreakerPath(...a);
const isProtectedSecretPath = (...a) => getShellMod().isProtectedSecretPath(...a);
const isRepoWideSearchCommand = (...a) => getShellMod().isRepoWideSearchCommand(...a);
const normalizeCommandSignature = (...a) => getShellMod().normalizeCommandSignature(...a);
const realpathSafe = (...a) => getShellMod().realpathSafe(...a);
const resolveCanonicalPath = (...a) => getShellMod().resolveCanonicalPath(...a);
const rewriteBuildOrBenchCommand = (...a) => getShellMod().rewriteBuildOrBenchCommand(...a);

export {
  capParallelismFlags,
  checkCircuitBreakerCommand,
  checkDestructiveCommand,
  checkForcePushCommand,
  checkSecretCommand,
  inspectShellLargeDiffBypass,
  isCircuitBreakerPath,
  isProtectedSecretPath,
  normalizeCommandSignature,
  rewriteBuildOrBenchCommand,
};

const LARGE_FILE_MIN_LINES = 180;
const MULTI_FILE_MIN_LINES = 120;
const MAX_UNANALYZED_SINGLE_LINES = 120;
const MAX_UNANALYZED_CUMULATIVE_LINES = 150;
const MAX_ANALYZED_SINGLE_LINES = 160;
const MAX_ANALYZED_CUMULATIVE_LINES = 500;
const HIGH_CTX_MAX_READ_LINES = 110;
const HIGH_CTX_CUMULATIVE_LINES = 130;
const HIGH_CTX_ANALYZED_CUMULATIVE_LINES = 220;
// [workaround:high-ctx-threshold|added:2026-12|prune:when the context window ladder is derived from model config] See HARNESS_DECISIONS.md.
const HIGH_CTX_THRESHOLD = 130_000;
const MULTI_FILE_WINDOW_MS = 10 * 60 * 1000;
const MULTI_FILE_MIN_SLICE = 40;
const NARROW_SURGICAL_SLICE_MAX = 60;
const NARROW_SLICE_MULTI_MIN_FILES = 4;
const NARROW_SLICE_MULTI_MIN_LINES = 180;
const MULTI_FILE_MAX_OTHER_FILES = 1; // 1st >120L file allowed (up to slice cap); 2nd triggers free_analyze_files
const ANALYZED_TTL_MS = 30 * 60 * 1000;
const FAILED_FALLBACK_TTL_MS = 5 * 60 * 1000;
const MAX_NEW_DRAFTABLE_LINES = 45;
const MAX_NEW_GENERAL_LINES = 75;
const DRAFT_ATTEMPT_TTL_MS = 15 * 60 * 1000;
const CREATED_FILE_TTL_MS = 15 * 60 * 1000;
const AGENT_EDIT_WINDOW_MS = 15 * 60 * 1000;
const AGENT_EDIT_MIN_FILES = 3;
const AGENT_EDIT_MIN_LINES = 100;
const AGENT_EDIT_HARD_FILES = 4;
const AGENT_EDIT_HARD_MIN_LINES = 80;
const AGENT_EDIT_MICRO_EXEMPT_LINES = 10;
const MAX_AGENT_SURGICAL_OVERRIDES = 2;
const ASK_DIFF_TTL_MS = 15 * 60 * 1000;
// [workaround:max-neon-workers-per-swarm|added:2026-12|prune:when swarm-routing natively enforces per-model worker caps] See HARNESS_DECISIONS.md.
const MAX_NEON_WORKERS_PER_SWARM = 2;
const CONSECUTIVE_READ_STREAK_MIN = 3;
const CONSECUTIVE_READ_DISTINCT_MIN = 2;
const CONSECUTIVE_READ_WINDOW_MS = 10 * 60 * 1000;
const LARGE_LOG_MIN_LINES = 120;
const MAX_TEST_EDIT_LINES = 45;
const CODEGRAPH_TTL_MS = 20 * 60 * 1000;
const CODEGRAPH_RG_MAX_WITHOUT_CALL = 1;
const ESCAPE_TTL_MS = 3 * 60 * 1000;
const PARALLEL_INHERIT_WINDOW_MS = 15 * 1000;
const LOCK_STALE_MS = 5000;
const LOCK_WAIT_MS = Number.isFinite(Number(process.env.RULE_GUARD_LOCK_WAIT_MS)) && Number(process.env.RULE_GUARD_LOCK_WAIT_MS) > 0 ? Number(process.env.RULE_GUARD_LOCK_WAIT_MS) : 600;
const CMD_FAILURE_TTL_MS = 10 * 60 * 1000;
const CMD_FAILURE_STRIKE_LIMIT = 2;
const CMD_FAILURE_MAX_ENTRIES = 32;
const TELEMETRY_MAX_BYTES = 2 * 1024 * 1024;
const TELEMETRY_MAX_BACKUPS = 3;
const STATE_PRUNE_INTERVAL_MS = 60 * 60 * 1000;
const STATE_TTL_MS = 24 * 60 * 60 * 1000;
const STATE_MAX_ENTRIES = 500;
const CONSECUTIVE_READ_TINY_LINES = 35;
const CONSECUTIVE_READ_TINY_BYTES = 1536;
const READ_LINE_COUNT_CAP = Math.max(MAX_UNANALYZED_SINGLE_LINES, MAX_ANALYZED_SINGLE_LINES, 500) + 1;
const READ_LINE_COUNT_MAX_BYTES = 2 * 1024 * 1024;
const STATE_DIR = process.env.RULE_GUARD_STATE_DIR || path.join(os.tmpdir(), `agy-rule-guard-${process.getuid?.() ?? 'user'}`);

// [workaround:forbidden-swarm-models|added:2026-12|prune:when swarm-routing policy ships in the upstream model catalog] See HARNESS_DECISIONS.md.
const FORBIDDEN_SWARM_MODEL_RE = /\b(carbon|opus)\b|helium.*xhigh|xhigh.*helium/i;
const NEON_XHIGH_RE = /\bneon\b.*xhigh|xhigh.*\bneon\b/i;
const NEON_MODEL_RE = /\bneon\b/i;
const HELIUM_LOW_RE = /helium.*low|low.*helium/i;
// [workaround:monitor-name-pin|added:2026-12|prune:when monitor workers are configured by role instead of name] See HARNESS_DECISIONS.md.
const MONITOR_NAME_RE = /^monitor(?:-|$)/;
const STEP_OUTPUT_PATH_RE = /\/\.system_generated\/steps\/\d+\/output\.txt$/;
const HOST_GENERATED_PATH_RE = /\/\.system_generated\/(?:steps|swarm)\//;
const LOG_FILE_RE = /\.log$/i;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|specs?)\/|\.(?:test|spec)\.[a-z0-9]+$/i;
const SWARM_WORKER_TRANSCRIPT_RE = /\(recorded on the board as #\d+\s+for\s+@/i;
const UUID_CONV_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const SWARM_BRIEF_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  '- Tier 0 (`~/.local/bin/free-router`, $0 quota — maximize usage without lowering quality; NO shell cat/heredoc bypasses):\n' +
  '  • Analyze >180L files/logs, large command/test/diff outputs, >=2 files >120L, or 3+ consecutive file reads: `~/.local/bin/free-router analyze -i "<question>" <file1> [file2...]`\n' +
  '  • Draft new files >45L (tests/docs/scripts) or >75L (general), and test-file edits >45L: `~/.local/bin/free-router draft -o <out_path> -i "<spec>" -c <ref1> [ref2...]`\n' +
  '  • Delegate bounded multi-file/bulk edits (>=3 files & >=100L, or >=4 files & >=80L of mechanical/refactor/test/doc work): `~/.local/bin/free-router agent -w "<dir>" -T "<spec>"` (always review `git diff` + run tests; CLI has no 3-min MCP cap)\n' +
  '  • First-pass diff/code review (>150L diffs) & synthesis: `~/.local/bin/free-router review --diff-range <base>..HEAD` (independent critic) or `~/.local/bin/free-router ask --diff-range <base>..HEAD "<review prompt>"` (or `--diff` / `--staged`)\n' +
  '- CodeGraph: run `codegraph explore "<query>"` BEFORE grep/find/read_file whenever `.codegraph/` exists.\n' +
  '- Builds/tests/benchmarks: wrap builds/tests/linters with `~/.local/bin/bg-build` (cap `-j4`/`--maxWorkers=4`; serialized via lock) and benchmarks with `~/.local/bin/bench-run`.\n' +
  '- Context cap: stay < 200K tokens (analyze first, then targeted slices <= 160L; read cap tightens to 110L at 185K); wrap up and post if nearing 170K.';

const SUBAGENT_MCP_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  '- Tier 0 (`free-router` MCP, $0 quota — maximize usage without lowering quality):\n' +
  '  • `free_analyze_files` BEFORE reading >180L files/logs, large command/test/diff outputs, >=2 files >120L, or 3+ consecutive file reads (targeted slices <=160L after).\n' +
  '  • `free_write_draft` for new files >45L (tests/docs/scripts) or >75L (general), and test-file edits >45L.\n' +
  '  • Multi-file edits (>=3 files & >=100L, or >=4 files & >=80L): sync `free_agent_task` is capped at ~160s — use `background:true` + `free_agent_status` or CLI `~/.local/bin/free-router agent` (no 3-min MCP cap) for >2 min work; review `git diff` + verify.\n' +
  '  • Large diffs (>150L) & first-pass reviews: `~/.local/bin/free-router review --diff` / MCP `free_ask(mode="critic")` (or `~/.local/bin/free-router ask --diff "<review prompt>"` / `--diff-range`).\n' +
  '- CodeGraph: call `codegraph_explore` BEFORE grep/find/read_file when `.codegraph/` exists.\n' +
  '- Builds/tests: wrap heavy builds/tests with `~/.local/bin/bg-build` (`-j4`) and benchmarks with `~/.local/bin/bench-run`.';

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function maybePruneStateDir(nowMs = Date.now()) {
  try {
    const stampPath = path.join(STATE_DIR, '.last-prune');
    try {
      const st = fs.statSync(stampPath);
      if (nowMs - st.mtimeMs < STATE_PRUNE_INTERVAL_MS) return;
    } catch {
      // no stamp yet -> run prune
    }
    try {
      fs.writeFileSync(stampPath, `${nowMs}\n`, { mode: 0o600 });
    } catch {
      // best effort stamp
    }
    const entries = fs.readdirSync(STATE_DIR);
    const liveJsonEntries = [];
    for (const name of entries) {
      if (name === '.last-prune') continue;
      const isJson = name.endsWith('.json');
      const isLock = name.endsWith('.lock');
      if (!isJson && !isLock) continue;
      const fullPath = path.join(STATE_DIR, name);
      try {
        const st = fs.statSync(fullPath);
        if (!st.isFile()) continue;
        const ageMs = nowMs - st.mtimeMs;
        const isStaleJson = isJson && ageMs > STATE_TTL_MS;
        let isStaleLock = false;
        if (isLock && ageMs > LOCK_STALE_MS) {
          const info = readLockInfo(fullPath);
          const pid = Number.parseInt(String(info?.raw || '').split(':')[0], 10);
          if (Number.isInteger(pid) && pid > 0) {
            isStaleLock = !isPidAlive(pid);
          } else {
            isStaleLock = ageMs > Math.max(LOCK_STALE_MS * 20, 10 * 60_000);
          }
        }
        if (isStaleJson || isStaleLock) {
          fs.unlinkSync(fullPath);
        } else if (isJson) {
          liveJsonEntries.push({ fullPath, mtimeMs: st.mtimeMs });
        }
      } catch {
        // ignore race / missing entry
      }
    }
    if (liveJsonEntries.length > STATE_MAX_ENTRIES) {
      liveJsonEntries.sort((a, b) => a.mtimeMs - b.mtimeMs);
      const excess = liveJsonEntries.length - STATE_MAX_ENTRIES;
      for (let i = 0; i < excess; i += 1) {
        try {
          fs.unlinkSync(liveJsonEntries[i].fullPath);
        } catch {
          // ignore unlink errors
        }
      }
    }
  } catch {
    // opportunistic pruning is fail-open
  }
}

function ensureStateDir() {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    maybePruneStateDir();
  } catch {
    // ignore
  }
}

function stateFileFor(convId) {
  const safe = crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 32);
  return path.join(STATE_DIR, `${safe}.json`);
}

let _sleepArr = null;
function sleepMs(ms) {
  const waitMs = Math.max(0, Math.min(Number(ms) || 0, 500));
  if (waitMs === 0) return;
  try {
    if (!_sleepArr) {
      _sleepArr = new Int32Array(new SharedArrayBuffer(4));
    }
    Atomics.wait(_sleepArr, 0, 0, waitMs);
  } catch {
    // Non-burning fallback when Atomics.wait is unavailable
  }
}

const LOCK_OPEN_READ_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);

function readLockInfo(lockPath) {
  let fd = null;
  try {
    fd = fs.openSync(lockPath, LOCK_OPEN_READ_FLAGS);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return null;
    const buf = Buffer.alloc(256);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    return {
      ino: st.ino,
      mtimeMs: st.mtimeMs,
      raw: buf.subarray(0, n).toString('utf8').trim(),
    };
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function unlinkIfSameInode(lockPath, expectedIno) {
  try {
    const lst = fs.lstatSync(lockPath);
    if (lst.isFile() && lst.ino === expectedIno) {
      fs.unlinkSync(lockPath);
      return true;
    }
  } catch {
    // ignore
  }
  return false;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function acquireLock(convId) {
  ensureStateDir();
  const lockPath = `${stateFileFor(convId)}.lock`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  while (Date.now() <= deadline) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      const token = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString('hex')}`;
      let ino = null;
      try {
        fs.writeSync(fd, `${token}\n`);
        ino = fs.fstatSync(fd).ino;
      } finally {
        fs.closeSync(fd);
      }
      return { lockPath, token, ino };
    } catch (err) {
      if (err?.code !== 'EEXIST') return null;
      try {
        const info = readLockInfo(lockPath);
        if (!info) continue;
        const ageMs = Date.now() - info.mtimeMs;
        if (ageMs > LOCK_STALE_MS) {
          const pid = Number(info.raw.split(':')[0]);
          const veryStale = ageMs > LOCK_STALE_MS * 2;
          if (!veryStale && Number.isInteger(pid) && pid > 0 && isPidAlive(pid)) {
            sleepMs(10 + Math.floor(Math.random() * 10));
            continue;
          }
          // Serialize stale-lock reclaim across concurrent waiters via a dedicated O_EXCL mutex
          // so two reclaimers can never race on renameSync/linkSync or unlink a freshly acquired lock.
          const reclaimPath = `${lockPath}.reclaim`;
          let reclaimFd = null;
          try {
            reclaimFd = fs.openSync(reclaimPath, 'wx', 0o600);
          } catch (rErr) {
            if (rErr?.code === 'EEXIST') {
              try {
                const rst = fs.lstatSync(reclaimPath);
                if (rst.isFile() && Date.now() - rst.mtimeMs > LOCK_STALE_MS) {
                  unlinkIfSameInode(reclaimPath, rst.ino);
                }
              } catch {
                // ignore
              }
            }
          }
          if (reclaimFd !== null) {
            try {
              fs.closeSync(reclaimFd);
              const info2 = readLockInfo(lockPath);
              if (info2) {
                const age2 = Date.now() - info2.mtimeMs;
                const pid2 = Number(info2.raw.split(':')[0]);
                const stillStale =
                  info2.ino === info.ino &&
                  info2.raw === info.raw &&
                  age2 > LOCK_STALE_MS &&
                  (age2 > LOCK_STALE_MS * 2 || !(Number.isInteger(pid2) && pid2 > 0 && isPidAlive(pid2)));
                if (stillStale) {
                  unlinkIfSameInode(lockPath, info2.ino);
                }
              }
            } catch {
              // lock already gone or replaced
            } finally {
              try {
                fs.unlinkSync(reclaimPath);
              } catch {
                // ignore
              }
            }
            continue;
          }
        }
      } catch {
        continue;
      }
      sleepMs(10 + Math.floor(Math.random() * 10));
    }
  }
  return null;
}

function releaseLock(lock) {
  if (!lock?.lockPath) return;
  try {
    const info = readLockInfo(lock.lockPath);
    if (info && info.ino === lock.ino && info.raw === lock.token) {
      unlinkIfSameInode(lock.lockPath, info.ino);
    }
  } catch {
    // ignore
  }
}

function withSessionLock(convId, fn, onLockTimeout) {
  const lock = acquireLock(convId);
  if (!lock) {
    if (typeof onLockTimeout === 'function') return onLockTimeout();
    return {
      decision: 'deny',
      reason: '[rule-guard] Session state lock is busy; retry this call.',
    };
  }
  try {
    return fn();
  } finally {
    releaseLock(lock);
  }
}

const STATE_ARRAY_KEYS = [
  'recentInheritSubagents',
  'agentSurgicalOverrides',
];

const STATE_OBJECT_KEYS = [
  'analyzedFiles',
  'draftedFiles',
  'createdFiles',
  'fileReadRanges',
  'recentLargeReads',
  'recentNarrowUnanalyzed',
  'recentExistingEdits',
  'consecutiveReads',
  'swarmNeonWorkers',
  'rgWithoutCodegraph',
  'cmdFailures',
  'consecCmdFailure',
  'editFailures',
  'fileEditBursts',
  'freeRouterFailed',
  'escapes',
  'readEscapes',
  'diffEscapes',
  'editAgentEscapes',
  'testEditEscapes',
  'writeOverwriteEscapes',
  'rgEscapes',
  'researchSubagentEscapes',
  'swarmSelfSwapEscapes',
  'ctxCache',
];

function sanitizeStateShape(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {};
  }
  for (const key of STATE_ARRAY_KEYS) {
    if (key in parsed && !Array.isArray(parsed[key])) {
      parsed[key] = [];
    }
  }
  for (const key of STATE_OBJECT_KEYS) {
    const val = parsed[key];
    if (key in parsed && (!val || typeof val !== 'object' || Array.isArray(val))) {
      parsed[key] = {};
    }
  }
  return parsed;
}

function loadState(convId) {
  try {
    const raw = fs.readFileSync(stateFileFor(convId), 'utf8');
    const parsed = JSON.parse(raw);
    return sanitizeStateShape(parsed);
  } catch {
    return {};
  }
}

function saveState(convId, state) {
  let tmp = null;
  try {
    ensureStateDir();
    const target = stateFileFor(convId);
    tmp = `${target}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    fs.renameSync(tmp, target);
    tmp = null;
    return true;
  } catch {
    if (tmp) {
      try {
        fs.unlinkSync(tmp);
      } catch {
        // ignore cleanup failure
      }
    }
    return false;
  }
}

export function getTelemetryPath() {
  if (process.env.RULE_GUARD_TELEMETRY_DISABLE === '1') return '';
  const override = process.env.RULE_GUARD_TELEMETRY_PATH;
  if (typeof override === 'string' && override.trim()) return override;
  return path.join(HOME_DIR, '.gemini', 'config', 'rule-guard-telemetry.jsonl');
}

export function appendTelemetryEvent(event) {
  try {
    const filePath = getTelemetryPath();
    if (!filePath) return;
    const line = `${JSON.stringify(event)}\n`;
    if (
      Boolean(process.env.RULE_GUARD_TELEMETRY_PATH) ||
      process.env.RULE_GUARD_TELEMETRY_FORCE_ROTATE === '1' ||
      (process.pid & 63) === 0
    ) {
      try {
        const st = fs.statSync(filePath);
        if (st.isFile() && st.size > TELEMETRY_MAX_BYTES) {
          for (let i = TELEMETRY_MAX_BACKUPS - 1; i >= 1; i -= 1) {
            try {
              fs.renameSync(`${filePath}.${i}`, `${filePath}.${i + 1}`);
            } catch {
              // backup slot may not exist yet
            }
          }
          fs.renameSync(filePath, `${filePath}.1`);
        }
      } catch {
        // no existing file yet or dir missing
      }
    }
    try {
      fs.appendFileSync(filePath, line, { mode: 0o600 });
    } catch (err) {
      if (err?.code === 'ENOENT') {
        fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
        fs.appendFileSync(filePath, line, { mode: 0o600 });
      }
    }
  } catch {
    // telemetry is fail-open and must never break a hook
  }
}

export function isAuditOnlyMode() {
  return process.env.RULE_GUARD_AUDIT_ONLY === '1' || process.env.RULE_GUARD_AUDIT_ONLY === 'true';
}

const HARD_SAFETY_PATTERNS = [
  /protected secret|secret|env dump|\/proc\/.*environ/i,
  /force push/i,
  /destructive|broad recursive permission|pipe-to-shell/i,
  /circuit-breaker/i,
  /session-lock|lock contention|failed to acquire lock|session state lock/i,
];

export function classifyGuardResult(mode, toolName, res) {
  const decision = res?.decision || (res?.injectSteps ? 'inject' : 'allow');
  const reason = String(res?.reason || '');
  const hardSafety = HARD_SAFETY_PATTERNS.some((re) => re.test(reason));
  const override = Boolean(res?.override) || /\boverride\b/i.test(reason);
  if (decision === 'allow' && !res?.injectSteps) {
    return { decision, reason, hardSafety: false, rule: 'allow', override };
  }
  const tool = String(toolName || '').toLowerCase();
  let rule = 'other';
  let subrule = '';
  if (/protected secret|\bsecret\b|env dump|\/proc\/.*environ/i.test(reason)) rule = 'secret';
  else if (/force push/i.test(reason)) rule = 'force_push';
  else if (/destructive|broad recursive permission|pipe-to-shell/i.test(reason)) rule = 'destructive';
  else if (/circuit-breaker/i.test(reason)) rule = 'circuit_breaker';
  else if (/session-lock|lock contention|failed to acquire lock|session state lock/i.test(reason)) rule = 'lock_timeout';
  else if (/2-strike|loop guard/i.test(reason)) rule = 'loop_2strike';
  else if (/first-pass diff review|raw `git (?:diff|show)`|large diff/i.test(reason)) rule = 'large_diff';
  else if (/codegraph/i.test(reason)) rule = 'codegraph';
  else if (
    /free_analyze_files|free-router analyze|whole-file (?:read|shell read)|slice of|shell read|consecutive file reads|cumulative reads|byteoffset|large saved command|narrow.*slices/i.test(
      reason
    )
  ) {
    rule = 'read_cap';
    if (/consecutive file reads/i.test(reason)) subrule = 'consecutive';
    else if (/cumulative reads/i.test(reason)) subrule = 'cum_cap';
    else if (/narrow.*slices/i.test(reason)) subrule = 'narrow_multi';
    else subrule = 'single_cap';
  } else if (
    tool === 'write_file' ||
    tool === 'write_to_file' ||
    /free_write_draft|free-router draft|creating new file|growing newly-created stub|direct write/i.test(reason)
  ) {
    rule = 'write_cap';
  } else if (
    /edit_file|free_agent_surgical|free_agent_task|free-router agent|surgical override|distinct files/i.test(reason)
  ) {
    rule = 'edit_bulk';
  } else if (/swarm-routing|swarm|monitor workers|neon workers/i.test(reason)) {
    rule = 'swarm_guard';
  } else if (/invoke_subagent|subagent|flash_lite|parallel `invoke_subagent`/i.test(reason)) {
    rule = 'subagent_guard';
  } else if (
    mode === 'PreInvocation' ||
    res?.injectSteps ||
    /HANDOFF\.md|rollover|context (?:is|cap)|200K|230K/i.test(reason)
  ) {
    rule = 'context_cap';
  }
  return { decision, reason, hardSafety, rule, ...(subrule ? { subrule } : {}), override };
}

export function applyAuditOnlyIfEnabled(mode, toolName, res) {
  const meta = classifyGuardResult(mode, toolName, res);
  const auditOnly = isAuditOnlyMode();
  if (
    auditOnly &&
    mode === 'PreToolUse' &&
    !meta.hardSafety &&
    (meta.decision === 'deny' || meta.decision === 'ask')
  ) {
    return {
      output: { decision: 'allow' },
      meta: { ...meta, decision: 'allow', enforced: false, auditOnly: true, originalDecision: meta.decision },
    };
  }
  return { output: res, meta: { ...meta, enforced: true, auditOnly } };
}

export function extractCommandFailure(payload, cmdLine = '') {
  if (typeof payload?.error === 'string' && payload.error.trim().length > 0) return true;
  const candidateCodes = [
    payload?.toolResponse?.exitCode,
    payload?.toolResponse?.exit_code,
    payload?.result?.exitCode,
    payload?.result?.exit_code,
    payload?.exitCode,
    payload?.exit_code,
  ];
  for (const code of candidateCodes) {
    if (typeof code === 'number' && Number.isFinite(code) && code !== 0) {
      if (code === 1 && isBenignExitOneCommand(cmdLine)) continue;
      return true;
    }
  }
  const candidateTexts = [
    payload?.toolResponse?.output,
    payload?.toolResponse?.content,
    payload?.result?.output,
    payload?.result?.content,
    typeof payload?.toolResponse === 'string' ? payload.toolResponse : '',
    typeof payload?.result === 'string' ? payload.result : '',
  ];
  for (const txt of candidateTexts) {
    if (typeof txt !== 'string' || !txt) continue;
    const m = /Command exited with code (\d+)/i.exec(txt);
    if (m) {
      const code = Number(m[1]);
      if (Number.isFinite(code) && code !== 0) {
        if (code === 1 && isBenignExitOneCommand(cmdLine)) continue;
        return true;
      }
    }
  }
  return false;
}

export function summarizeTelemetry(filePath = getTelemetryPath()) {
  const summary = {
    total: 0,
    byRule: {},
    bySubrule: {},
    byDecision: {},
    auditOnlyDowngraded: 0,
    hardSafetyBlocks: 0,
    latencyMs: { p50: 0, p95: 0, max: 0 },
  };
  if (!filePath) return summary;
  let raw = '';
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return summary;
  }
  const latencies = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let ev = null;
    try {
      ev = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!ev || typeof ev !== 'object') continue;
    summary.total += 1;
    const rule = typeof ev.rule === 'string' && ev.rule ? ev.rule : 'unknown';
    summary.byRule[rule] = (summary.byRule[rule] || 0) + 1;
    if (typeof ev.subrule === 'string' && ev.subrule) { summary.bySubrule[ev.subrule] = (summary.bySubrule[ev.subrule] || 0) + 1; }
    const decision = typeof ev.decision === 'string' && ev.decision ? ev.decision : 'unknown';
    summary.byDecision[decision] = (summary.byDecision[decision] || 0) + 1;
    if (ev.audit_only === true && ev.enforced === false) summary.auditOnlyDowngraded += 1;
    if (ev.hard_safety === true) summary.hardSafetyBlocks += 1;
    const lat = Number(ev.latency_ms);
    if (Number.isFinite(lat) && lat >= 0) latencies.push(lat);
  }
  latencies.sort((a, b) => a - b);
  const percentile = (p) => {
    if (latencies.length === 0) return 0;
    const idx = Math.min(latencies.length - 1, Math.max(0, Math.ceil((p / 100) * latencies.length) - 1));
    return Number(latencies[idx].toFixed(2));
  };
  summary.latencyMs = {
    p50: percentile(50),
    p95: percentile(95),
    max: latencies.length ? Number(latencies[latencies.length - 1].toFixed(2)) : 0,
  };
  return summary;
}

function resolveSwarmWorker(state, payload, convId) {
  if (payload?.isSwarmWorker === true) {
    const dirty = state.isSwarmWorker !== true;
    state.isSwarmWorker = true;
    return { isSwarmWorker: true, dirty };
  }
  if (typeof state.isSwarmWorker === 'boolean') {
    return { isSwarmWorker: state.isSwarmWorker, dirty: false };
  }
  let tp = typeof payload?.transcriptPath === 'string' ? payload.transcriptPath.trim() : '';
  if (!tp && typeof convId === 'string' && UUID_CONV_RE.test(convId)) {
    tp = path.join(HOME_DIR, '.gemini', 'antigravity', 'brain', convId, '.system_generated', 'logs', 'transcript.jsonl');
  }
  if (!tp) return { isSwarmWorker: false, dirty: false };
  let fd = null;
  try {
    const st = fs.statSync(tp);
    if (!st.isFile() || st.size <= 0) return { isSwarmWorker: false, dirty: false };
    const len = Math.min(1024, st.size);
    const buf = Buffer.alloc(len);
    fd = fs.openSync(tp, 'r');
    fs.readSync(fd, buf, 0, len, 0);
    const matched = SWARM_WORKER_TRANSCRIPT_RE.test(buf.toString('utf8'));
    state.isSwarmWorker = matched;
    return { isSwarmWorker: matched, dirty: true };
  } catch {
    return { isSwarmWorker: false, dirty: false };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function resetConsecutiveReads(state) {
  state.consecutiveReads = { ts: 0, files: [], count: 0 };
}

function isLogOrCommandOutput(resolved, base) {
  const norm = String(resolved || '').replace(/\\/g, '/');
  if (STEP_OUTPUT_PATH_RE.test(norm)) return true;
  if (LOG_FILE_RE.test(String(base || ''))) return true;
  return false;
}

function recordCliUsage(state, cliUsage, nowMs) {
  let dirty = false;
  if (cliUsage.analyzePaths.length > 0) {
    state.lastFreeAnalyzeAt = nowMs;
    state.analyzedFiles = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
    state.fileReadRanges =
      state.fileReadRanges && typeof state.fileReadRanges === 'object' ? state.fileReadRanges : {};
    state.recentLargeReads = pruneTimestampMap(state.recentLargeReads, nowMs, MULTI_FILE_WINDOW_MS);
    state.recentNarrowUnanalyzed = pruneTimestampMap(state.recentNarrowUnanalyzed, nowMs, MULTI_FILE_WINDOW_MS);
    for (const res of cliUsage.analyzePaths) {
      state.analyzedFiles[res] = nowMs;
      delete state.fileReadRanges[res];
      delete state.recentLargeReads[res];
      delete state.recentNarrowUnanalyzed[res];
    }
    dirty = true;
  }
  if (cliUsage.draftPaths.length > 0) {
    state.lastFreeDraftAt = nowMs;
    state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
    for (const res of cliUsage.draftPaths) {
      state.draftedFiles[res] = nowMs;
    }
    dirty = true;
  }
  if (cliUsage.usedAgent) {
    state.lastFreeAgentAt = nowMs;
    state.recentExistingEdits = {};
    state.agentSurgicalOverrides = [];
    state.editAgentEscapes = {};
    dirty = true;
  }
  if (cliUsage.usedAskDiff) {
    state.lastFreeAskDiffAt = nowMs;
    dirty = true;
  }
  if (cliUsage.usedCodegraph) {
    state.lastCodegraphAt = nowMs;
    state.rgWithoutCodegraph = {};
    dirty = true;
  }
  if (
    cliUsage.analyzePaths.length > 0 ||
    cliUsage.draftPaths.length > 0 ||
    cliUsage.usedAgent ||
    cliUsage.usedAskDiff
  ) {
    resetConsecutiveReads(state);
    dirty = true;
  }
  return dirty;
}

const _freeRouterInstalledCache = new Map();

function hasFreeRouterInstalled() {
  const binPath = path.resolve(FREE_ROUTER_BIN);
  if (_freeRouterInstalledCache.has(binPath)) {
    return _freeRouterInstalledCache.get(binPath);
  }
  let exists = false;
  try {
    exists = fs.existsSync(binPath);
  } catch {
    exists = false;
  }
  _freeRouterInstalledCache.set(binPath, exists);
  return exists;
}

function normEditField(val) {
  return val === undefined || val === null ? '' : String(val);
}

/** Deterministic serialization of edit args for test-file override keys. */
function normalizeEditPayloadForDigest(args) {
  if (Array.isArray(args.Edits)) {
    return JSON.stringify({
      kind: 'Edits',
      edits: args.Edits.map((e) => ({
        Target: normEditField(e?.Target),
        Replacement: normEditField(e?.Replacement),
        StartLine: e?.StartLine ?? null,
        EndLine: e?.EndLine ?? null,
      })),
    });
  }
  if (Array.isArray(args.ReplacementChunks)) {
    return JSON.stringify({
      kind: 'ReplacementChunks',
      chunks: args.ReplacementChunks.map((c) => ({
        TargetContent: normEditField(c?.TargetContent),
        ReplacementContent: normEditField(c?.ReplacementContent),
        StartLine: c?.StartLine ?? null,
        EndLine: c?.EndLine ?? null,
      })),
    });
  }
  return JSON.stringify({
    kind: 'single',
    Target: normEditField(args.Target ?? args.TargetContent),
    Replacement: normEditField(args.Replacement ?? args.ReplacementContent),
    StartLine: args.StartLine ?? null,
    EndLine: args.EndLine ?? null,
  });
}

function editPayloadDigest(args) {
  return crypto.createHash('sha256').update(normalizeEditPayloadForDigest(args)).digest('hex');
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

function consecutiveReadState(state, nowMs) {
  const cur = state.consecutiveReads && typeof state.consecutiveReads === 'object' ? state.consecutiveReads : {};
  const ts = Number(cur.ts || 0);
  if (!ts || nowMs - ts > CONSECUTIVE_READ_WINDOW_MS) {
    return { ts: 0, files: [], count: 0 };
  }
  const files = Array.isArray(cur.files) ? cur.files.filter((p) => typeof p === 'string' && p) : [];
  return { ts, files, count: Number(cur.count || 0) };
}

function evaluateConsecutiveReadStreak(state, opts, nowMs) {
  const {
    resolved,
    escapeKey: rangeEscapeKey,
    requestedLines,
    lineCount = 0,
    fileBytes = 0,
    hasExplicitBounds,
    wasAnalyzed,
    isStepOutput = false,
    isSwarm,
  } = opts;
  if (wasAnalyzed || isStepOutput) return { deny: false, dirty: false };
  if (hasExplicitBounds && requestedLines > 0 && requestedLines <= NARROW_SURGICAL_SLICE_MAX) {
    return { deny: false, dirty: false };
  }
  if (
    lineCount > 0 &&
    lineCount <= CONSECUTIVE_READ_TINY_LINES &&
    fileBytes > 0 &&
    fileBytes <= CONSECUTIVE_READ_TINY_BYTES
  ) {
    return { deny: false, dirty: false };
  }
  if (!hasFreeRouterInstalled()) return { deny: false, dirty: false };

  const streak = consecutiveReadState(state, nowMs);
  const nextFiles = streak.files.includes(resolved) ? streak.files : [...streak.files, resolved];
  const nextCount = streak.count + 1;
  const distinct = nextFiles.length;
  if (nextCount < CONSECUTIVE_READ_STREAK_MIN || distinct < CONSECUTIVE_READ_DISTINCT_MIN) {
    return { deny: false, dirty: false, next: { ts: nowMs, files: nextFiles, count: nextCount } };
  }

  state.readEscapes = pruneTimestampMap(state.readEscapes, nowMs, ESCAPE_TTL_MS);
  const escapeKey = `streak:${rangeEscapeKey ?? resolved}`;
  if (state.readEscapes[escapeKey]) {
    delete state.readEscapes[escapeKey];
    resetConsecutiveReads(state);
    return { deny: false, dirty: true };
  }
  state.readEscapes[escapeKey] = nowMs;
  const pathsJson = JSON.stringify(nextFiles.slice(-6));
  const cliPaths = nextFiles.slice(-6).map((p) => JSON.stringify(p)).join(' ');
  const hint = isSwarm
    ? `\`~/.local/bin/free-router analyze -i "<what you need from these files>" ${cliPaths}\``
    : `call_mcp_tool(ServerName="free-router", ToolName="free_analyze_files", Arguments={"paths": ${pathsJson}, "instruction": "<what you need from these files>"})`;
  return {
    deny: true,
    dirty: true,
    reason:
      `[rule-guard] ${nextCount} consecutive file reads across ${distinct} files without calling free-router. ` +
      `Batch the remaining recon into one Tier 0 ($0 quota) analyze call: ${hint}. ` +
      `Targeted <= ${NARROW_SURGICAL_SLICE_MAX}L slices with explicit StartLine/EndLine stay allowed. ` +
      `Only if this exact read is required for a surgical verification step, repeat this exact call once to override.`,
  };
}

function recordConsecutiveRead(state, next, nowMs) {
  if (next) {
    state.consecutiveReads = next;
    return true;
  }
  const streak = consecutiveReadState(state, nowMs);
  state.consecutiveReads = streak;
  return false;
}

function findCodegraphRepoRoot(startDir) {
  if (!startDir || typeof startDir !== 'string') return null;
  let dir = realpathSafe(path.resolve(startDir));
  const homeNorm = realpathSafe(HOME_DIR);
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

function evaluateReadBudget(state, opts, nowMs) {
  const {
    resolved,
    base,
    lineCount,
    start,
    end,
    requestedLines,
    hasSlice,
    hasExplicitBounds,
    hasByteOffset,
    isHostGenerated,
    isStepOutput = false,
    isLogOrCommandOutput: isLogOutput,
    escapeKey,
    channel, // 'read_file' | 'shell'
  } = opts;

  const isNarrowSurgicalSlice =
    channel === 'read_file' &&
    Boolean(hasExplicitBounds) &&
    requestedLines > 0 &&
    requestedLines <= NARROW_SURGICAL_SLICE_MAX;
  const countsTowardMulti =
    !isHostGenerated && !isStepOutput && !isNarrowSurgicalSlice && requestedLines > MULTI_FILE_MIN_SLICE;

  const isLargeFile = lineCount > LARGE_FILE_MIN_LINES;
  const isMultiEligible = lineCount > MULTI_FILE_MIN_LINES;
  const highCtx = Number(state.lastCtxTokens || 0) >= HIGH_CTX_THRESHOLD;
  const ctxNote = highCtx ? ' (tightened because context >= 130K)' : '';

  state.analyzedFiles = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
  state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
  state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
  state.fileReadRanges = pruneTimestampMap(state.fileReadRanges, nowMs, ANALYZED_TTL_MS);
  state.recentLargeReads = pruneTimestampMap(state.recentLargeReads, nowMs, MULTI_FILE_WINDOW_MS);
  state.recentNarrowUnanalyzed = pruneTimestampMap(state.recentNarrowUnanalyzed, nowMs, MULTI_FILE_WINDOW_MS);
  state.readEscapes = pruneTimestampMap(state.readEscapes, nowMs, ESCAPE_TTL_MS);

  const wasAnalyzed = Boolean(state.analyzedFiles[resolved] || state.draftedFiles[resolved]);
  const hasFailed = Boolean(state.freeRouterFailed[resolved]);
  const frInstalled = hasFreeRouterInstalled();

  // Files <= 120L always pass whole reads (single cap applies only to > 180L files)
  if (!isMultiEligible && requestedLines <= MAX_ANALYZED_SINGLE_LINES) {
    return { allowed: true, dirty: false };
  }

  const singleCap = highCtx
    ? HIGH_CTX_MAX_READ_LINES
    : wasAnalyzed || hasFailed
      ? MAX_ANALYZED_SINGLE_LINES
      : MAX_UNANALYZED_SINGLE_LINES;
  const unanalyzedCumCap = highCtx ? HIGH_CTX_CUMULATIVE_LINES : MAX_UNANALYZED_CUMULATIVE_LINES;
  const analyzedCumCap = highCtx ? HIGH_CTX_ANALYZED_CUMULATIVE_LINES : MAX_ANALYZED_CUMULATIVE_LINES;

  const existingEntry = state.fileReadRanges[resolved];
  const existingRanges = Array.isArray(existingEntry?.ranges) ? existingEntry.ranges : [];
  const existingLines = countUniqueLines(existingRanges);
  const projectedRanges = mergeLineRanges([...existingRanges, [start, end]]);
  const projectedLines = countUniqueLines(projectedRanges);

  let denyKind = null;
  let targetDesc = '';
  let suggestPaths = [resolved];

  const isSwarm = Boolean(state.isSwarmWorker);
  const analyzeToolLabel = isSwarm ? 'free-router analyze' : 'free_analyze_files';

  if (hasByteOffset && isLargeFile && !wasAnalyzed && !hasFailed) {
    denyKind = 'byte_offset';
    targetDesc = `ByteOffset read on unanalyzed large file ${base} (${lineCount}L > ${LARGE_FILE_MIN_LINES}L) is blocked until ${analyzeToolLabel} runs.`;
  } else if (isLargeFile && requestedLines > singleCap) {
    denyKind = 'single';
    targetDesc = hasSlice
      ? `${channel === 'shell' ? 'Shell read' : 'Slice'} of ${base} (${lineCount}L file) requests ${requestedLines} lines (> ${singleCap}L cap${ctxNote}).`
      : `Whole-file ${channel === 'shell' ? 'shell read' : 'read'} of ${base} has ${lineCount} lines (> ${singleCap}L cap${ctxNote}).`;
  } else if (
    isLogOutput &&
    !wasAnalyzed &&
    !hasFailed &&
    lineCount > LARGE_LOG_MIN_LINES &&
    requestedLines > LARGE_LOG_MIN_LINES
  ) {
    denyKind = 'log';
    targetDesc =
      `Large saved command/test/diff output ${base} (${lineCount}L > ${LARGE_LOG_MIN_LINES}L) should be analyzed, not dumped into context.`;
  } else if (!isHostGenerated && isLargeFile && !wasAnalyzed && !hasFailed && projectedLines > unanalyzedCumCap && existingLines > 0) {
    denyKind = 'cumulative';
    targetDesc =
      `Cumulative reads on unanalyzed ${base} (${lineCount}L) would reach ${projectedLines} lines ` +
      `(already read ${existingLines}L; cap ${unanalyzedCumCap}L${ctxNote}). Do NOT split large files into multiple slices.`;
  } else if (!isHostGenerated && isLargeFile && wasAnalyzed && !hasFailed && projectedLines > analyzedCumCap && existingLines > 0) {
    denyKind = 'analyzed_cumulative';
    targetDesc =
      `Cumulative reads on analyzed ${base} (${lineCount}L) would reach ${projectedLines} lines ` +
      `(cap ${analyzedCumCap}L${ctxNote}). Ask ${analyzeToolLabel} a follow-up question instead of dumping the whole file.`;
  } else if (
    isMultiEligible &&
    !wasAnalyzed &&
    !hasFailed &&
    countsTowardMulti &&
    !state.recentLargeReads[resolved]
  ) {
    const recentOtherFiles = Object.keys(state.recentLargeReads).filter(
      (p) => p !== resolved && !state.analyzedFiles[p]
    );
    if (recentOtherFiles.length >= MULTI_FILE_MAX_OTHER_FILES) {
      denyKind = 'multi';
      suggestPaths = [...recentOtherFiles.slice(-3), resolved];
      targetDesc =
        `Reading ${recentOtherFiles.length + 1} distinct unanalyzed files > ${MULTI_FILE_MIN_LINES}L within 10m ` +
        `without calling ${analyzeToolLabel}.`;
    }
  } else if (isMultiEligible && !isHostGenerated && !wasAnalyzed && !hasFailed && isNarrowSurgicalSlice) {
    const prevNarrow = state.recentNarrowUnanalyzed[resolved];
    const nextNarrowLines = Number(prevNarrow?.lines || 0) + requestedLines;
    const projectedNarrow = {};
    for (const [p, entry] of Object.entries(state.recentNarrowUnanalyzed)) {
      if (!state.analyzedFiles[p]) projectedNarrow[p] = entry;
    }
    projectedNarrow[resolved] = { ts: nowMs, lines: nextNarrowLines };
    const narrowFiles = Object.keys(projectedNarrow);
    const narrowTotalLines = Object.values(projectedNarrow).reduce((acc, v) => acc + Number(v?.lines || 0), 0);
    if (
      narrowFiles.length >= NARROW_SLICE_MULTI_MIN_FILES &&
      narrowTotalLines >= NARROW_SLICE_MULTI_MIN_LINES
    ) {
      denyKind = 'narrow_multi';
      suggestPaths = narrowFiles.slice(-6);
      targetDesc =
        `Narrow-slicing ${narrowFiles.length} distinct unanalyzed files > ${MULTI_FILE_MIN_LINES}L ` +
        `(~${narrowTotalLines}L total in 10m) without calling ${analyzeToolLabel}.`;
    }
  }

  const recordAllowed = () => {
    if (isMultiEligible && !isHostGenerated) {
      state.fileReadRanges[resolved] = { ts: nowMs, ranges: projectedRanges };
      if (!wasAnalyzed && countsTowardMulti) {
        state.recentLargeReads[resolved] = nowMs;
      }
      if (!wasAnalyzed && isNarrowSurgicalSlice) {
        const prevNarrow = state.recentNarrowUnanalyzed[resolved];
        state.recentNarrowUnanalyzed[resolved] = {
          ts: nowMs,
          lines: Number(prevNarrow?.lines || 0) + requestedLines,
        };
      }
      return true;
    }
    return false;
  };

  if (!denyKind) {
    return { allowed: true, dirty: recordAllowed() };
  }

  const hasRecentOutage = Object.keys(state.freeRouterFailed || {}).length > 0;
  // Coalesce parallel-batch read_file denies across distinct files within 5s so a single turn
  // never triggers 4-5 consecutive retry-burst denies.
  if (
    channel === 'read_file' &&
    state.lastReadDenyPath &&
    state.lastReadDenyPath !== resolved &&
    nowMs - Number(state.lastReadDenyAt || 0) <= 5000
  ) {
    recordAllowed();
    return { allowed: true, dirty: true };
  }

  // Allow 1-repeat override ONLY when:
  //   - free-router is NOT installed, OR
  //   - free-router genuinely failed on this file or had a recent session outage (fallback), OR
  //   - file was ALREADY analyzed via free_analyze_files (for deep audits / follow-up slices or shell inspection), OR
  //   - this is a multi-file narrow surgical slice nudge (<= 60L slice across >= 4 unanalyzed files).
  // NEVER allow blind 2x repeat bypass on unanalyzed whole/large reads when free-router is installed!
  const escapePermitted = !frInstalled || hasFailed || hasRecentOutage || wasAnalyzed || denyKind === 'narrow_multi';
  if (escapePermitted) {
    if (state.readEscapes[escapeKey]) {
      delete state.readEscapes[escapeKey];
      recordAllowed();
      return { allowed: true, dirty: true };
    }
    state.readEscapes[escapeKey] = nowMs;
  }
  state.lastReadDenyAt = nowMs;
  state.lastReadDenyPath = resolved;

  const pathsJson = JSON.stringify(suggestPaths);
  const cliPaths = suggestPaths.map((p) => JSON.stringify(p)).join(' ');
  const frCallHint = isSwarm
    ? `\`~/.local/bin/free-router analyze -i "<what you need, asking for exact line numbers>" ${cliPaths}\`.`
    : `call_mcp_tool(ServerName="free-router", ToolName="free_analyze_files", Arguments={"paths": ${pathsJson}, "instruction": "<what you need, asking for exact line numbers>"}) ` +
      `— or in /swarm: \`~/.local/bin/free-router analyze -i "<question>" ${cliPaths}\`.`;

  if (wasAnalyzed && channel === 'shell') {
    return {
      allowed: false,
      dirty: escapePermitted,
      reason:
        `[rule-guard] ${targetDesc} ` +
        `This file was already analyzed via ${analyzeToolLabel}, but large shell reads remain guarded to protect context. ` +
        `Prefer a narrow read_file slice (<= ${singleCap}L) or a follow-up Tier 0 ($0 quota) query: ${frCallHint}` +
        ` Only if this shell read is strictly needed right now, repeat this exact command once to override.`,
    };
  }

  if (wasAnalyzed && channel !== 'shell' && denyKind === 'single') {
    return {
      allowed: false,
      dirty: escapePermitted,
      reason:
        `[rule-guard] ${targetDesc} ` +
        `This file was already analyzed/drafted via Tier 0; keep each direct read_file slice <= ${singleCap}L ` +
        `to keep context lean, or repeat this exact call once to override if verbatim lines are strictly needed right now.`,
    };
  }

  const tailNote = escapePermitted
    ? ' Only if verbatim lines are strictly needed right now, repeat this exact call once to override.'
    : ` Repeating this read or using shell cat/head/sed will stay BLOCKED until ${analyzeToolLabel} runs (automatic fallback unlocks if free-router returns an error).`;

  return {
    allowed: false,
    dirty: escapePermitted,
    reason:
      `[rule-guard] ${targetDesc} ` +
      (isSwarm ? `Run Tier 0 ($0 quota) CLI FIRST: ` : `Call Tier 0 ($0 quota) FIRST (no schema read needed): `) +
      frCallHint +
      tailNote,
  };
}

function evaluateWriteBudget(state, opts, nowMs) {
  const { resolved, base, lineCount, append, existsNow, channel } = opts;

  if (ALLOWLIST_BASENAMES.has(base) || WRITE_SKIP_PATH_RE.test(resolved.replace(/\\/g, '/'))) {
    return { allowed: true, dirty: false };
  }

  state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
  state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
  state.createdFiles = pruneTimestampMap(state.createdFiles, nowMs, CREATED_FILE_TTL_MS);

  const createdEntry = state.createdFiles[resolved];
  const isNewOrSessionStub = !existsNow || Boolean(createdEntry);
  if (!isNewOrSessionStub) {
    return { allowed: true, dirty: false };
  }

  const prevLines = createdEntry ? Number(createdEntry.lines || 0) : 0;
  const effectiveLines = append ? prevLines + lineCount : Math.max(lineCount, prevLines);
  const isDraftable = DRAFTABLE_FILE_RE.test(resolved.replace(/\\/g, '/'));
  const threshold = isDraftable ? MAX_NEW_DRAFTABLE_LINES : MAX_NEW_GENERAL_LINES;

  if (effectiveLines <= threshold) {
    state.createdFiles[resolved] = { ts: nowMs, lines: effectiveLines };
    return { allowed: true, dirty: true };
  }

  // Unlock for THIS SPECIFIC FILE if free_write_draft ran/failed on it, or on a recent session-wide free-router outage
  const attemptedThisFile = Boolean(state.draftedFiles[resolved]);
  const failedThisFile = Boolean(state.freeRouterFailed[resolved]);
  const hasRecentOutage = Object.keys(state.freeRouterFailed || {}).length > 0;
  if (attemptedThisFile || failedThisFile || hasRecentOutage || !hasFreeRouterInstalled()) {
    return { allowed: true, dirty: false };
  }

  const isSwarm = Boolean(state.isSwarmWorker);
  const mcpCall =
    `call_mcp_tool(ServerName="free-router", ToolName="free_write_draft", ` +
    `Arguments={"output_path": ${JSON.stringify(resolved)}, "instruction": "<detailed spec>", "context_paths": []})`;
  const cliCall = `\`~/.local/bin/free-router draft -o ${JSON.stringify(resolved)} -i "<spec>" -c <refs>\``;
  const draftCallHint = isSwarm ? cliCall : `${mcpCall} — or in /swarm: ${cliCall}`;
  const draftToolLabel = isSwarm ? 'free-router draft' : 'free_write_draft';
  const verb = existsNow
    ? `growing newly-created stub ${base} to ${effectiveLines} lines`
    : `creating new file ${base} (${effectiveLines} lines)`;

  return {
    allowed: false,
    dirty: false,
    reason:
      `[rule-guard] Blocked ${verb} (> ${threshold}L threshold) directly via ${channel}. ` +
      `${isSwarm ? 'Run Tier 0 ($0 quota) CLI FIRST' : 'Call Tier 0 ($0 quota) FIRST'}: ${draftCallHint}. ` +
      `Direct writes unlock automatically for THIS file once ${draftToolLabel} runs (or fails). ` +
      `Repeating write_file, using Append=true, creating a stub + edit_file, or shell heredocs will stay BLOCKED.`,
  };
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
    if (toolName === 'free_analyze_files') {
      const paths = Array.isArray(toolArgs.paths)
        ? toolArgs.paths.filter((p) => typeof p === 'string' && p.trim())
        : [];
      const instruction = typeof toolArgs.instruction === 'string' ? toolArgs.instruction.trim() : '';
      if (paths.length === 0 || instruction.length < 10) {
        return {
          decision: 'deny',
          reason:
            '[rule-guard] Invalid free_analyze_files call: provide non-empty `paths` array and a concrete `instruction` (>= 10 chars).',
        };
      }
      for (const p of paths) {
        if (isProtectedSecretPath(p, cwd)) {
          return {
            decision: 'deny',
            reason: `[rule-guard] Blocked free_analyze_files targeting protected secret file (${path.basename(p)}).`,
          };
        }
      }
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        const nextAnalyzed = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
        const nextRanges =
          state.fileReadRanges && typeof state.fileReadRanges === 'object' ? { ...state.fileReadRanges } : {};
        let recorded = 0;
        for (const p of paths) {
          const res = resolveCanonicalPath(p, cwd);
          try {
            if (res && fs.existsSync(res) && fs.statSync(res).isFile()) {
              nextAnalyzed[res] = nowMs;
              delete nextRanges[res];
              recorded += 1;
            }
          } catch {
            // ignore inaccessible/nonexistent paths
          }
        }
        if (recorded === 0) {
          return {
            decision: 'deny',
            reason:
              '[rule-guard] Invalid free_analyze_files call: none of the provided `paths` exist as regular files.',
          };
        }
        state.lastFreeAnalyzeAt = nowMs;
        state.analyzedFiles = nextAnalyzed;
        state.fileReadRanges = nextRanges;
        state.recentLargeReads = pruneTimestampMap(state.recentLargeReads, nowMs, MULTI_FILE_WINDOW_MS);
        state.recentNarrowUnanalyzed = pruneTimestampMap(state.recentNarrowUnanalyzed, nowMs, MULTI_FILE_WINDOW_MS);
        for (const res of Object.keys(nextAnalyzed)) {
          delete state.recentLargeReads[res];
          delete state.recentNarrowUnanalyzed[res];
        }
        resetConsecutiveReads(state);
        saveState(convId, state);
        return { decision: 'allow' };
      });
    }

    if (toolName === 'free_write_draft') {
      const outPath = typeof toolArgs.output_path === 'string' ? toolArgs.output_path.trim() : '';
      const instruction = typeof toolArgs.instruction === 'string' ? toolArgs.instruction.trim() : '';
      if (!outPath || instruction.length < 15) {
        return {
          decision: 'deny',
          reason:
            '[rule-guard] Invalid free_write_draft call: provide `output_path` and a real specification in `instruction` (>= 15 chars).',
        };
      }
      if (isProtectedSecretPath(outPath, cwd)) {
        return {
          decision: 'deny',
          reason: `[rule-guard] Blocked free_write_draft targeting protected secret file (${path.basename(outPath)}).`,
        };
      }
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        state.lastFreeDraftAt = nowMs;
        state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
        const res = resolveCanonicalPath(outPath, cwd);
        if (res) state.draftedFiles[res] = nowMs;
        resetConsecutiveReads(state);
        saveState(convId, state);
        return { decision: 'allow' };
      });
    }

    if (toolName === 'free_agent_task') {
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        state.lastFreeAgentAt = nowMs;
        state.recentExistingEdits = {};
        state.agentSurgicalOverrides = [];
        state.editAgentEscapes = {};
        resetConsecutiveReads(state);
        saveState(convId, state);
        return { decision: 'allow' };
      });
    }

    if (toolName === 'free_agent_status' || toolName === 'free_ask') {
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        if (toolName === 'free_ask') {
          state.lastFreeAskAt = nowMs;
        }
        resetConsecutiveReads(state);
        saveState(convId, state);
        return { decision: 'allow' };
      });
    }
  } else if (serverName === 'codegraph') {
    const query = typeof toolArgs.query === 'string' ? toolArgs.query.trim() : '';
    if (toolName === 'codegraph_explore' && query.length > 0) {
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        state.lastCodegraphAt = nowMs;
        state.rgWithoutCodegraph = {};
        saveState(convId, state);
        return { decision: 'allow' };
      });
    }
  }

  return { decision: 'allow' };
}

export function handlePostToolUse(payload, nowMs = Date.now()) {
  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const args = payload?.toolCall?.args || {};
  const errorText = typeof payload?.error === 'string' ? payload.error.trim() : '';
  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const convId = payload?.conversationId || 'default';

  if (FAST_SYNTAX_TOOLS.has(toolName)) {
    const rawTarget = args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
    const isEditTool =
      toolName === 'edit_file' || toolName === 'replace_file_content' || toolName === 'multi_replace_file_content';
    if (isEditTool && typeof rawTarget === 'string' && rawTarget.trim()) {
      const resolved = resolveCanonicalPath(rawTarget, cwd);
      const isPolicyDenial = /\[rule-guard\]|denied by pre-tool hook/i.test(errorText);
      if (resolved && !isPolicyDenial) {
        withSessionLock(
          convId,
          () => {
            const state = loadState(convId);
            const editFails =
              state.editFailures && typeof state.editFailures === 'object' ? state.editFailures : {};
            const bursts =
              state.fileEditBursts && typeof state.fileEditBursts === 'object' ? state.fileEditBursts : {};
            for (const [k, v] of Object.entries(editFails)) {
              if (!Number(v?.lastAt || 0) || nowMs - Number(v.lastAt) > CMD_FAILURE_TTL_MS) delete editFails[k];
            }
            for (const [k, v] of Object.entries(bursts)) {
              if (!Number(v?.lastAt || 0) || nowMs - Number(v.lastAt) > CMD_FAILURE_TTL_MS) delete bursts[k];
            }
            if (errorText) {
              const prev = editFails[resolved];
              editFails[resolved] = { count: Number(prev?.count || 0) + 1, lastAt: nowMs };
            } else {
              delete editFails[resolved];
              const prevB = bursts[resolved];
              bursts[resolved] = {
                count: Number(prevB?.count || 0) + 1,
                lastAt: nowMs,
                warned: Boolean(prevB?.warned),
              };
            }
            state.editFailures = editFails;
            state.fileEditBursts = bursts;
            saveState(convId, state);
          },
          () => ({})
        );
      }
    }
    if (errorText) return {};
    if (typeof rawTarget !== 'string' || !rawTarget.trim()) return {};
    const ext = path.extname(rawTarget).toLowerCase();
    if (!FAST_SYNTAX_EXTS.has(ext)) return {};
    return getFastSyntaxMod().runFastSyntaxCheck(payload);
  }

  if (toolName === 'call_mcp_tool') {
    const serverName = String(args.ServerName ?? args.serverName ?? args.server ?? '').toLowerCase();
    const mcpTool = String(args.ToolName ?? args.toolName ?? args.tool ?? '').toLowerCase();
    if (serverName !== 'free-router') return {};
    const toolArgs = parseMaybeJson(args.Arguments ?? args.arguments);

    const targets = [];
    if (mcpTool === 'free_analyze_files' && Array.isArray(toolArgs.paths)) {
      for (const p of toolArgs.paths) {
        if (typeof p === 'string' && p.trim() && !isProtectedSecretPath(p, cwd)) {
          targets.push(resolveCanonicalPath(p, cwd));
        }
      }
    } else if (
      mcpTool === 'free_write_draft' &&
      typeof toolArgs.output_path === 'string' &&
      toolArgs.output_path.trim() &&
      !isProtectedSecretPath(toolArgs.output_path, cwd)
    ) {
      targets.push(resolveCanonicalPath(toolArgs.output_path, cwd));
    } else if (mcpTool === 'free_agent_task') {
      targets.push('__agent__');
    } else if (mcpTool === 'free_ask') {
      targets.push('__ask__');
    }
    if (targets.length === 0) return {};

    withSessionLock(
      convId,
      () => {
        const state = loadState(convId);
        state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
        for (const res of targets) {
          if (!res) continue;
          if (errorText) {
            state.freeRouterFailed[res] = nowMs;
          } else {
            delete state.freeRouterFailed[res];
          }
        }
        saveState(convId, state);
      },
      () => ({})
    );
    return {};
  }

  if (toolName === 'run_command') {
    const cmdVal = typeof args.CommandLine === 'string' ? args.CommandLine : args.command;
    const sig = normalizeCommandSignature(typeof cmdVal === 'string' ? cmdVal : '');
    const sigKey = sig ? crypto.createHash('sha256').update(sig).digest('hex').slice(0, 16) : '';
    const failed = extractCommandFailure(payload, typeof cmdVal === 'string' ? cmdVal : '');
    const targets = failed ? extractStandaloneFreeRouterTargets(cmdVal, cwd) : [];
    const cli = !errorText && !failed ? extractVerifiedCliToolUsage(cmdVal, cwd) : null;
    const hasCliUsage = Boolean(
      cli &&
        (cli.analyzePaths.length > 0 ||
          cli.draftPaths.length > 0 ||
          cli.usedAgent ||
          cli.usedAskDiff ||
          cli.usedCodegraph)
    );
    if (!sigKey && targets.length === 0 && !hasCliUsage) return {};
    withSessionLock(
      convId,
      () => {
        const state = loadState(convId);
        let dirty = false;
        if (targets.length > 0) {
          state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
          for (const res of targets) {
            if (res) state.freeRouterFailed[res] = nowMs;
          }
          dirty = true;
        }
        if (hasCliUsage && recordCliUsage(state, cli, nowMs)) {
          dirty = true;
        }
        const failures =
          state.cmdFailures && typeof state.cmdFailures === 'object' ? state.cmdFailures : {};
        let pruned = false;
        for (const [key, entry] of Object.entries(failures)) {
          const lastAt = Number(entry?.lastAt || 0);
          if (!lastAt || nowMs - lastAt > CMD_FAILURE_TTL_MS) {
            delete failures[key];
            pruned = true;
          }
        }
        if (sigKey) {
          if (failed) {
            const prev = failures[sigKey];
            failures[sigKey] = { count: Number(prev?.count || 0) + 1, lastAt: nowMs };
            const entries = Object.entries(failures);
            if (entries.length > CMD_FAILURE_MAX_ENTRIES) {
              entries
                .sort((a, b) => Number(a[1]?.lastAt || 0) - Number(b[1]?.lastAt || 0))
                .slice(0, entries.length - CMD_FAILURE_MAX_ENTRIES)
                .forEach(([key]) => delete failures[key]);
            }
            const prevConsec =
              state.consecCmdFailure && typeof state.consecCmdFailure === 'object' ? state.consecCmdFailure : {};
            const consecFresh =
              Number(prevConsec.lastAt || 0) > 0 && nowMs - Number(prevConsec.lastAt) <= CMD_FAILURE_TTL_MS;
            state.consecCmdFailure = {
              count: (consecFresh ? Number(prevConsec.count || 0) : 0) + 1,
              lastAt: nowMs,
            };
            dirty = true;
          } else {
            if (Object.prototype.hasOwnProperty.call(failures, sigKey)) {
              delete failures[sigKey];
              dirty = true;
            }
            if (state.consecCmdFailure && Number(state.consecCmdFailure.count || 0) > 0) {
              state.consecCmdFailure = {};
              dirty = true;
            }
          }
        }
        state.cmdFailures = failures;
        if (dirty || pruned) saveState(convId, state);
      },
      () => ({})
    );
  }

  return {};
}

function isFreeRouterStepOutput(resolvedPath) {
  const norm = resolvedPath.replace(/\\/g, '/');
  if (!STEP_OUTPUT_PATH_RE.test(norm)) return false;
  let fd = null;
  try {
    const st = fs.statSync(resolvedPath);
    if (!st.isFile() || st.size <= 0 || st.size > 512 * 1024) return false;
    const len = Math.min(256, st.size);
    const buf = Buffer.alloc(len);
    fd = fs.openSync(resolvedPath, 'r');
    fs.readSync(fd, buf, 0, len, st.size - len);
    return /\[free-router:\s*[^\]]+\]/.test(buf.toString('utf8'));
  } catch {
    return false;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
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

  const resolved = resolveCanonicalPath(rawPath, cwd);
  const base = path.basename(resolved);
  const ext = path.extname(resolved).toLowerCase();
  if (ALLOWLIST_BASENAMES.has(base) || BINARY_EXTS.has(ext) || isFreeRouterStepOutput(resolved)) {
    return { decision: 'allow' };
  }
  const normResolved = resolved.replace(/\\/g, '/');
  const isStepOutput = STEP_OUTPUT_PATH_RE.test(normResolved);
  const logOrCommandOutput = isLogOrCommandOutput(resolved, base);
  const isHostGenerated = HOST_GENERATED_PATH_RE.test(normResolved) && !logOrCommandOutput;

  let fileBytes = 0;
  try {
    const st = fs.statSync(resolved);
    if (st.isFile()) fileBytes = st.size;
  } catch {
    fileBytes = 0;
  }
  const lineCount = countLinesFast(resolved, READ_LINE_COUNT_MAX_BYTES, READ_LINE_COUNT_CAP);
  const hasStart = args.StartLine !== undefined && args.StartLine !== null;
  const hasEnd = args.EndLine !== undefined && args.EndLine !== null;
  const hasByteOffset = Number(args.ByteOffset ?? 0) > 0;

  let start = 1;
  let end = Math.max(1, lineCount || 1);
  let requestedLines = lineCount;
  let escapeKey = resolved;
  let invertedEndLineFix = null;

  if (hasStart && hasEnd) {
    const rawStart = Number(args.StartLine);
    const rawEnd = Number(args.EndLine);
    start = Math.max(1, Number.isFinite(rawStart) ? Math.floor(rawStart) : 1);
    if (Number.isFinite(rawEnd) && rawEnd > 0 && start > Math.floor(rawEnd)) {
      const computedEnd = start + Math.floor(rawEnd) - 1;
      end = lineCount > 0 ? Math.min(lineCount, computedEnd) : computedEnd;
      invertedEndLineFix = end;
    } else {
      end = Math.max(start, Number.isFinite(rawEnd) ? Math.floor(rawEnd) : start);
    }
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
  if (hasByteOffset) {
    escapeKey = `${escapeKey}:byte@${Number(args.ByteOffset) || 0}`;
  }

  const convId = payload?.conversationId || 'default';
  return withSessionLock(convId, () => {
    const state = loadState(convId);
    const { dirty: swarmDirty } = resolveSwarmWorker(state, payload, convId);
    const verdict = evaluateReadBudget(
      state,
      {
        resolved,
        base,
        lineCount,
        start,
        end,
        requestedLines,
        hasSlice: hasStart || hasEnd,
        hasExplicitBounds: hasStart && hasEnd,
        hasByteOffset,
        isHostGenerated,
        isStepOutput,
        isLogOrCommandOutput: logOrCommandOutput,
        escapeKey,
        channel: 'read_file',
      },
      nowMs
    );
    if (!verdict.allowed) {
      if (verdict.dirty || swarmDirty) saveState(convId, state);
      return { decision: 'deny', reason: verdict.reason };
    }
    let clearedEditFail = false;
    if (state.editFailures && Object.prototype.hasOwnProperty.call(state.editFailures, resolved)) {
      delete state.editFailures[resolved];
      clearedEditFail = true;
    }
    state.analyzedFiles = pruneTimestampMap(state.analyzedFiles, nowMs, ANALYZED_TTL_MS);
    const wasAnalyzed = Boolean(state.analyzedFiles[resolved] || state.draftedFiles?.[resolved]);
    const streak = evaluateConsecutiveReadStreak(
      state,
      {
        resolved,
        escapeKey,
        requestedLines,
        lineCount,
        fileBytes,
        hasExplicitBounds: hasStart && hasEnd,
        wasAnalyzed,
        isStepOutput,
        isSwarm: Boolean(state.isSwarmWorker),
      },
      nowMs
    );
    if (streak.deny) {
      saveState(convId, state);
      return { decision: 'deny', reason: streak.reason };
    }
    if (streak.next) recordConsecutiveRead(state, streak.next, nowMs);
    const notes = [];
    if (invertedEndLineFix !== null) {
      notes.push(
        `[rule-guard] Normalized inverted StartLine/EndLine (EndLine is an absolute line number, not a line count -> ${start}-${invertedEndLineFix}).`
      );
    }
    if (!wasAnalyzed && !isStepOutput && !isHostGenerated && !logOrCommandOutput && hasFreeRouterInstalled()) {
      const analyzeLabel = state.isSwarmWorker ? 'free-router analyze' : 'free_analyze_files';
      const recentLargeCount = Object.keys(state.recentLargeReads || {}).length;
      if (lineCount > MULTI_FILE_MIN_LINES && recentLargeCount === MULTI_FILE_MAX_OTHER_FILES) {
        notes.push(
          `[rule-guard] Heads-up: 1 unanalyzed >${MULTI_FILE_MIN_LINES}L file read in this 10m window — batch any 2nd >${MULTI_FILE_MIN_LINES}L file into one ${analyzeLabel} call to avoid a block.`
        );
      } else if (
        streak.next &&
        streak.next.count === CONSECUTIVE_READ_STREAK_MIN - 1 &&
        streak.next.files.length >= CONSECUTIVE_READ_DISTINCT_MIN
      ) {
        notes.push(
          `[rule-guard] Heads-up: ${streak.next.count} consecutive unanalyzed reads across ${streak.next.files.length} files — batch remaining recon into one ${analyzeLabel} call (or keep slices <=${NARROW_SURGICAL_SLICE_MAX}L).`
        );
      }
    }
    if (verdict.dirty || swarmDirty || streak.dirty || streak.next || clearedEditFail) saveState(convId, state);
    const out = { decision: 'allow' };
    if (invertedEndLineFix !== null) out.overwrite = { EndLine: invertedEndLineFix };
    if (notes.length > 0) out.additionalContext = notes.join(' ');
    return out;
  });
}

export function handleWriteGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const rawPath = args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
  const content = args.Content ?? args.CodeContent ?? args.content ?? '';
  if (typeof rawPath !== 'string' || !rawPath.trim() || typeof content !== 'string') {
    return { decision: 'allow' };
  }

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  if (isProtectedSecretPath(rawPath, cwd)) {
    return {
      decision: 'deny',
      reason: `[rule-guard] Blocked direct write to protected secret file (${path.basename(rawPath)}).`,
    };
  }
  if (isCircuitBreakerPath(rawPath, cwd)) {
    return {
      decision: 'ask',
      reason:
        '[rule-guard] Circuit-breaker protection: modifying live harness hook/permission file requires explicit user approval. Edit in ai-config and deploy via apply-config.py, or confirm to proceed.',
    };
  }

  const resolved = resolveCanonicalPath(rawPath, cwd);
  const base = path.basename(resolved);
  const append = args.Append === true;
  let existsNow = false;
  try {
    existsNow = fs.existsSync(resolved);
  } catch {
    return { decision: 'allow' };
  }

  const lineCount = content ? content.split('\n').length : 0;
  const convId = payload?.conversationId || 'default';

  return withSessionLock(convId, () => {
    const state = loadState(convId);
    const { dirty: swarmDirty } = resolveSwarmWorker(state, payload, convId);
    const verdict = evaluateWriteBudget(
      state,
      { resolved, base, lineCount, append, existsNow, channel: 'write_file' },
      nowMs
    );
    if (!verdict.allowed) {
      if (verdict.dirty || swarmDirty) saveState(convId, state);
      return { decision: 'deny', reason: verdict.reason };
    }

    const norm = resolved.replace(/\\/g, '/');
    const isPreExisting = existsNow && !state.createdFiles?.[resolved];
    if (
      isPreExisting &&
      !ALLOWLIST_BASENAMES.has(base) &&
      !WRITE_SKIP_PATH_RE.test(norm)
    ) {
      state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
      state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
      state.writeOverwriteEscapes = pruneTimestampMap(state.writeOverwriteEscapes, nowMs, ESCAPE_TTL_MS);
      state.recentExistingEdits = pruneTimestampMap(state.recentExistingEdits, nowMs, AGENT_EDIT_WINDOW_MS);
      const recentAgent =
        Number(state.lastFreeAgentAt || 0) > 0 && nowMs - Number(state.lastFreeAgentAt) <= AGENT_EDIT_WINDOW_MS;
      const draftedThisFile = Boolean(state.draftedFiles[resolved]);
      const failedThisFile = Boolean(state.freeRouterFailed[resolved]);
      const threshold = DRAFTABLE_FILE_RE.test(norm) ? MAX_NEW_DRAFTABLE_LINES : MAX_NEW_GENERAL_LINES;

      if (
        !append &&
        lineCount > threshold &&
        hasFreeRouterInstalled() &&
        !draftedThisFile &&
        !failedThisFile &&
        !recentAgent
      ) {
        const digest = crypto.createHash('sha1').update(content).digest('hex').slice(0, 12);
        const escapeKey = `overwrite:${resolved}:${digest}`;
        if (state.writeOverwriteEscapes[escapeKey]) {
          delete state.writeOverwriteEscapes[escapeKey];
        } else {
          state.writeOverwriteEscapes[escapeKey] = nowMs;
          saveState(convId, state);
          const isSwarm = Boolean(state.isSwarmWorker);
          const mcpCall =
            `call_mcp_tool(ServerName="free-router", ToolName="free_write_draft", ` +
            `Arguments={"output_path": ${JSON.stringify(resolved)}, "instruction": "<updated file spec>", "context_paths": [${JSON.stringify(resolved)}]})`;
          const cliCall = `\`~/.local/bin/free-router draft -o ${JSON.stringify(resolved)} -i "<spec>" -c ${JSON.stringify(resolved)}\``;
          return {
            decision: 'deny',
            reason:
              `[rule-guard] Full overwrite of existing file ${base} (${lineCount} lines > ${threshold}L threshold) via write_file. ` +
              `${isSwarm ? 'Run Tier 0 ($0 quota) CLI FIRST' : 'Call Tier 0 ($0 quota) FIRST'}: ${isSwarm ? cliCall : `${mcpCall} — or ${cliCall}`}. ` +
              `Only if a direct full overwrite is strictly needed right now, repeat this exact write once to override.`,
          };
        }
      }

      if (!recentAgent && lineCount > AGENT_EDIT_MICRO_EXEMPT_LINES) {
        const prevEntry = state.recentExistingEdits[resolved];
        state.recentExistingEdits[resolved] = {
          ts: nowMs,
          changedLines: Number(prevEntry?.changedLines || 0) + lineCount,
        };
      }
    }

    resetConsecutiveReads(state);
    saveState(convId, state);
    return { decision: 'allow' };
  });
}

export function handleEditGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const rawPath = args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.path ?? args.file_path ?? '';
  if (typeof rawPath !== 'string' || !rawPath.trim()) return { decision: 'allow' };

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  if (isProtectedSecretPath(rawPath, cwd)) {
    return {
      decision: 'deny',
      reason: `[rule-guard] Blocked direct edit of protected secret file (${path.basename(rawPath)}).`,
    };
  }
  if (isCircuitBreakerPath(rawPath, cwd)) {
    return {
      decision: 'ask',
      reason:
        '[rule-guard] Circuit-breaker protection: modifying live harness hook/permission file requires explicit user approval. Edit in ai-config and deploy via apply-config.py, or confirm to proceed.',
    };
  }

  const resolved = resolveCanonicalPath(rawPath, cwd);
  const base = path.basename(resolved);
  const convId = payload?.conversationId || 'default';

  // Compute net lines added and total replacement lines changed by this edit
  let addedLines = 0;
  let changedLines = 0;
  if (Array.isArray(args.Edits)) {
    for (const e of args.Edits) {
      const rep = typeof e?.Replacement === 'string' ? e.Replacement.split('\n').length : 0;
      const tgt = typeof e?.Target === 'string' ? e.Target.split('\n').length : 0;
      addedLines += Math.max(0, rep - tgt);
      changedLines += Math.max(rep, tgt);
    }
  } else if (Array.isArray(args.ReplacementChunks)) {
    for (const c of args.ReplacementChunks) {
      const rep = typeof c?.ReplacementContent === 'string' ? c.ReplacementContent.split('\n').length : 0;
      const tgt = typeof c?.TargetContent === 'string' ? c.TargetContent.split('\n').length : 0;
      addedLines += Math.max(0, rep - tgt);
      changedLines += Math.max(rep, tgt);
    }
  } else {
    const repStr = args.Replacement ?? args.ReplacementContent ?? '';
    const tgtStr = args.Target ?? args.TargetContent ?? '';
    if (typeof repStr === 'string') {
      const rep = repStr.split('\n').length;
      const tgt = typeof tgtStr === 'string' && tgtStr ? tgtStr.split('\n').length : 0;
      addedLines = Math.max(0, rep - tgt);
      changedLines = Math.max(rep, tgt);
    }
  }

  return withSessionLock(convId, () => {
    const state = loadState(convId);
    const { dirty: swarmDirty } = resolveSwarmWorker(state, payload, convId);
    // 2-strike blind edit-loop guard: if edit_file failed >= 2x in a row on this file without re-reading it, stop guessing.
    const editFails = state.editFailures && typeof state.editFailures === 'object' ? state.editFailures : {};
    const ef = editFails[resolved];
    if (ef && Number(ef.lastAt || 0) > 0 && nowMs - Number(ef.lastAt) <= CMD_FAILURE_TTL_MS && Number(ef.count || 0) >= CMD_FAILURE_STRIKE_LIMIT) {
      state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
      const escapeKey = `editLoop:${resolved}`;
      if (state.escapes[escapeKey]) {
        delete state.escapes[escapeKey];
        delete editFails[resolved];
        state.editFailures = editFails;
      } else {
        state.escapes[escapeKey] = nowMs;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            `[rule-guard] 2-strike edit-loop guard: edit_file failed ${ef.count} times in a row on ${base} without re-reading it. ` +
            `Call read_file on the target line range first instead of guessing targets! (Repeat once to override if already verified.)`,
        };
      }
    }
    let editThrashNote = '';
    const bursts = state.fileEditBursts && typeof state.fileEditBursts === 'object' ? state.fileEditBursts : {};
    const burst = bursts[resolved];
    if (burst && Number(burst.lastAt || 0) > 0 && nowMs - Number(burst.lastAt) <= CMD_FAILURE_TTL_MS && Number(burst.count || 0) >= 8 && !burst.warned) {
      burst.warned = true;
      state.fileEditBursts = bursts;
      editThrashNote = `[rule-guard] Edit-thrash notice: ${base} has already been edited ${burst.count} times in the last 10m. Step back, batch remaining edits via Edits, and verify the root cause before more incremental patches.`;
    }
    state.createdFiles = pruneTimestampMap(state.createdFiles, nowMs, CREATED_FILE_TTL_MS);
    if (state.createdFiles[resolved]) {
      if (addedLines <= 0) {
        resetConsecutiveReads(state);
        saveState(convId, state);
        return editThrashNote ? { decision: 'allow', additionalContext: editThrashNote } : { decision: 'allow' };
      }
      const verdict = evaluateWriteBudget(
        state,
        { resolved, base, lineCount: addedLines, append: true, existsNow: true, channel: 'edit_file' },
        nowMs
      );
      if (verdict.allowed) resetConsecutiveReads(state);
      if (verdict.dirty || swarmDirty || verdict.allowed) saveState(convId, state);
      return verdict.allowed
        ? (editThrashNote ? { decision: 'allow', additionalContext: editThrashNote } : { decision: 'allow' })
        : { decision: 'deny', reason: verdict.reason };
    }

    // Track multi-file / bulk edits to pre-existing files to encourage Tier 0 free_agent_task without risking quality
    if (ALLOWLIST_BASENAMES.has(base) || WRITE_SKIP_PATH_RE.test(resolved.replace(/\\/g, '/'))) {
      resetConsecutiveReads(state);
      saveState(convId, state);
      return editThrashNote ? { decision: 'allow', additionalContext: editThrashNote } : { decision: 'allow' };
    }

    resetConsecutiveReads(state);

    if (
      TEST_FILE_RE.test(resolved.replace(/\\/g, '/')) &&
      changedLines > MAX_TEST_EDIT_LINES &&
      hasFreeRouterInstalled()
    ) {
      state.draftedFiles = pruneTimestampMap(state.draftedFiles, nowMs, DRAFT_ATTEMPT_TTL_MS);
      state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
      state.testEditEscapes = pruneTimestampMap(state.testEditEscapes, nowMs, ESCAPE_TTL_MS);
      const draftedThisFile = Boolean(state.draftedFiles[resolved]);
      const failedThisFile = Boolean(state.freeRouterFailed[resolved]);
      if (!draftedThisFile && !failedThisFile) {
        const escapeKey = `testedit:${resolved}:${editPayloadDigest(args)}`;
        if (state.testEditEscapes[escapeKey]) {
          delete state.testEditEscapes[escapeKey];
        } else {
          state.testEditEscapes[escapeKey] = nowMs;
          saveState(convId, state);
          const isSwarm = Boolean(state.isSwarmWorker);
          const mcpCall =
            `call_mcp_tool(ServerName="free-router", ToolName="free_write_draft", ` +
            `Arguments={"output_path": ${JSON.stringify(resolved)}, "instruction": "<updated test spec>", "context_paths": []})`;
          const cliCall = `\`~/.local/bin/free-router draft -o ${JSON.stringify(resolved)} -i "<spec>" -c <refs>\``;
          const agentHint = isSwarm
            ? `\`~/.local/bin/free-router agent -w ${JSON.stringify(cwd)} -T "<multi-file test suite spec>"\``
            : `CLI \`~/.local/bin/free-router agent -w ${JSON.stringify(cwd)} -T "<spec>"\` (no 3-min MCP cap) or \`free_agent_task\` with background:true`;
          return {
            decision: 'deny',
            reason:
              `[rule-guard] Test-file edit on ${base} touches ~${changedLines}L (> ${MAX_TEST_EDIT_LINES}L). ` +
              `Draft the updated tests via Tier 0 ($0 quota) FIRST: ${isSwarm ? cliCall : `${mcpCall} — or ${cliCall}`}. ` +
              `For multi-file test suites, use ${agentHint}. You still review the draft and run the tests. ` +
              `Only if this is a tightly coupled surgical test fix, repeat this exact edit once to override.`,
          };
        }
      }
    }

    state.recentExistingEdits = pruneTimestampMap(state.recentExistingEdits, nowMs, AGENT_EDIT_WINDOW_MS);
    state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
    state.editAgentEscapes = pruneTimestampMap(state.editAgentEscapes, nowMs, ESCAPE_TTL_MS);

    const prevEntry = state.recentExistingEdits[resolved];
    const nextChanged = Number(prevEntry?.changedLines || 0) + changedLines;
    const projectedMap = {
      ...state.recentExistingEdits,
      [resolved]: { ts: nowMs, changedLines: nextChanged },
    };
    const fileCount = Object.keys(projectedMap).length;
    const totalChanged = Object.values(projectedMap).reduce((acc, v) => acc + Number(v?.changedLines || 0), 0);

    const recentAgent =
      Number(state.lastFreeAgentAt || 0) > 0 && nowMs - Number(state.lastFreeAgentAt) <= AGENT_EDIT_WINDOW_MS;
    const recentOverrides = Array.isArray(state.agentSurgicalOverrides)
      ? state.agentSurgicalOverrides.filter((ts) => nowMs - Number(ts) <= AGENT_EDIT_WINDOW_MS)
      : [];
    const hasRecentOutage = Object.keys(state.freeRouterFailed || {}).length > 0;
    const agentFailed = Boolean(state.freeRouterFailed.__agent__) || hasRecentOutage;
    const exceedsAgentThreshold =
      changedLines > AGENT_EDIT_MICRO_EXEMPT_LINES &&
      ((fileCount >= AGENT_EDIT_MIN_FILES && totalChanged >= AGENT_EDIT_MIN_LINES) ||
        (fileCount >= AGENT_EDIT_HARD_FILES && totalChanged >= AGENT_EDIT_HARD_MIN_LINES));

    if (exceedsAgentThreshold && hasFreeRouterInstalled() && !recentAgent && !agentFailed) {
      const overridesUsed = recentOverrides.length;
      const escapeKey = `agent:${resolved}:${editPayloadDigest(args)}`;
      if (overridesUsed < MAX_AGENT_SURGICAL_OVERRIDES && state.editAgentEscapes[escapeKey]) {
        delete state.editAgentEscapes[escapeKey];
        recentOverrides.push(nowMs);
        state.agentSurgicalOverrides = recentOverrides;
        state.recentExistingEdits = projectedMap;
        saveState(convId, state);
        return { decision: 'allow' };
      }
      const wsDir = JSON.stringify(cwd);
      const isSwarm = Boolean(state.isSwarmWorker);
      const agentToolLabel = isSwarm ? 'free-router agent' : 'free_agent_task';
      const agentCallHint = isSwarm
        ? `\`~/.local/bin/free-router agent -w ${wsDir} -T "<exact spec + files + test command>"\``
        : `CLI \`~/.local/bin/free-router agent -w ${wsDir} -T "<exact spec + files + test command>"\` ` +
          `(no 3-min MCP timeout) or call_mcp_tool(ServerName="free-router", ToolName="free_agent_task", ` +
          `Arguments={"workspace_dir": ${wsDir}, "task": "<exact spec + files + test command>", "background": true}) ` +
          `then poll free_agent_status — or in /swarm: \`~/.local/bin/free-router agent -w ${wsDir} -T "<spec>"\``;
      if (overridesUsed < MAX_AGENT_SURGICAL_OVERRIDES) {
        state.editAgentEscapes[escapeKey] = nowMs;
        state.agentSurgicalOverrides = recentOverrides;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            `[rule-guard] Editing ${fileCount} distinct files (~${totalChanged}L touched in 15m) directly via edit_file without calling ${agentToolLabel}. ` +
            `For bounded multi-file edits/refactors/tests/boilerplate, delegate to Tier 0 ($0 quota) FIRST: ` +
            `${agentCallHint} (then review \`git diff\` + run tests). ` +
            `Only if this edit is tightly coupled core logic requiring symbol-level precision, repeat this exact edit once for a single-edit surgical override (${overridesUsed + 1}/${MAX_AGENT_SURGICAL_OVERRIDES}; no blanket bypass).`,
        };
      }
      state.agentSurgicalOverrides = recentOverrides;
      saveState(convId, state);
      return {
        decision: 'deny',
        reason:
          `[rule-guard] Editing ${fileCount} distinct files (~${totalChanged}L touched in 15m) after already using ${overridesUsed}/${MAX_AGENT_SURGICAL_OVERRIDES} surgical overrides without calling ${agentToolLabel}. ` +
          `Delegate the remaining multi-file edits via Tier 0 ($0 quota) FIRST: ${agentCallHint} ` +
          `(calling ${agentToolLabel} unlocks follow-up surgical fixups for 15m; automatic fallback unlocks if free-router agent returns an error).`,
      };
    }

    state.recentExistingEdits = projectedMap;
    saveState(convId, state);
    return editThrashNote ? { decision: 'allow', additionalContext: editThrashNote } : { decision: 'allow' };
  });
}

export function handleSwarmGuard(payload) {
  const args = payload?.toolCall?.args || {};
  const action = String(args.action || '').toLowerCase();
  if (action === 'kill' || action === 'remove' || action === 'stop') {
    const convId = payload?.conversationId || 'default';
    const rawNames = [];
    if (typeof args.name === 'string' && args.name.trim()) rawNames.push(args.name.trim().toLowerCase());
    if (Array.isArray(args.names)) {
      for (const n of args.names) {
        if (typeof n === 'string' && n.trim()) rawNames.push(n.trim().toLowerCase());
      }
    }
    if (args.all === true || rawNames.length > 0) {
      withSessionLock(convId, () => {
        const state = loadState(convId);
        if (!state.swarmNeonWorkers || typeof state.swarmNeonWorkers !== 'object') return;
        let changed = false;
        if (args.all === true) {
          if (Object.keys(state.swarmNeonWorkers).length > 0) {
            state.swarmNeonWorkers = {};
            changed = true;
          }
        } else {
          for (const rn of rawNames) {
            if (Object.prototype.hasOwnProperty.call(state.swarmNeonWorkers, rn)) {
              delete state.swarmNeonWorkers[rn];
              changed = true;
            }
          }
        }
        if (changed) saveState(convId, state);
      });
    }
    return { decision: 'allow' };
  }
  if (action !== 'add' && action !== 'model') return { decision: 'allow' };

  const model = String(args.model || '');
  const targetName = String(args.name || '').trim().toLowerCase();
  if (model && FORBIDDEN_SWARM_MODEL_RE.test(model)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Model "${model}" violates swarm-routing policy (never use Carbon/Opus or Helium xHigh). ` +
        `Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
    };
  }
  const targetsWorker = action === 'add' || (action === 'model' && targetName && targetName !== 'coordinator');
  if (model && targetsWorker && NEON_XHIGH_RE.test(model)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Model "${model}" violates swarm-routing policy (Neon xHigh is coordinator-only; never assign to workers). ` +
        `Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
    };
  }

  // Guard unprompted coordinator self-downgrade/swap via swarm(action="model")
  // (Neon xHigh stays allowed for coordinator; 1-repeat override allows quota exhaustion / explicit user request)
  if (action === 'model' && model && !targetsWorker && !NEON_XHIGH_RE.test(model)) {
    const convId = payload?.conversationId || 'default';
    const nowMs = Date.now();
    const selfSwapVerdict = withSessionLock(convId, () => {
      const state = loadState(convId);
      state.swarmSelfSwapEscapes = pruneTimestampMap(state.swarmSelfSwapEscapes, nowMs, ESCAPE_TTL_MS);
      const key = model.trim().toLowerCase();
      if (state.swarmSelfSwapEscapes[key]) {
        delete state.swarmSelfSwapEscapes[key];
        saveState(convId, state);
        return null;
      }
      state.swarmSelfSwapEscapes[key] = nowMs;
      saveState(convId, state);
      return {
        decision: 'deny',
        reason:
          `[rule-guard] Blocked coordinator self-swap to "${model}": swarm-routing forbids switching your own model or reasoning level ` +
          `unless the user explicitly asked or your current model hit quota/capacity exhaustion. Keep the user's selected model. ` +
          `Only if the user explicitly requested this switch or you hit quota exhaustion, repeat this exact call once to override.`,
      };
    });
    if (selfSwapVerdict) return selfSwapVerdict;
  }

  if (action === 'model' && model && targetsWorker && targetName && !NEON_MODEL_RE.test(model)) {
    const convId = payload?.conversationId || 'default';
    withSessionLock(convId, () => {
      const state = loadState(convId);
      if (state.swarmNeonWorkers && Object.prototype.hasOwnProperty.call(state.swarmNeonWorkers, targetName)) {
        delete state.swarmNeonWorkers[targetName];
        saveState(convId, state);
      }
    });
  }

  if (action === 'add') {
    const name = targetName;
    if (MONITOR_NAME_RE.test(name) && (!model || !HELIUM_LOW_RE.test(model))) {
      return {
        decision: 'deny',
        reason:
          `[rule-guard] Worker "${name}" violates swarm-routing policy: monitor workers must be pinned strictly to "gemini-helium-low" ` +
          `(got "${model || 'default'}"). Skip monitor by default on swarms < ~60 min.`,
      };
    }

    if (model && NEON_MODEL_RE.test(model) && name && name !== 'coordinator') {
      const spawnCount =
        Array.isArray(args.tasks) && args.tasks.length > 0
          ? args.tasks.length
          : Number.isInteger(Number(args.n)) && Number(args.n) > 1
            ? Number(args.n)
            : 1;
      const spawnNames =
        spawnCount > 1 ? Array.from({ length: spawnCount }, (_, idx) => `${name}-${idx + 1}`) : [name];
      const convId = payload?.conversationId || 'default';
      const capVerdict = withSessionLock(convId, () => {
        const state = loadState(convId);
        const existing =
          state.swarmNeonWorkers && typeof state.swarmNeonWorkers === 'object' ? state.swarmNeonWorkers : {};
        const newNames = spawnNames.filter((n) => !existing[n]);
        if (Object.keys(existing).length + newNames.length > MAX_NEON_WORKERS_PER_SWARM) {
          return {
            decision: 'deny',
            reason:
              `[rule-guard] Cannot spawn Neon worker${spawnCount > 1 ? `s (${spawnNames.join(', ')})` : ` "${name}"`}: swarm already has ${Object.keys(existing).length} Neon workers` +
              `${Object.keys(existing).length > 0 ? ` (${Object.keys(existing).join(', ')})` : ''}. ` +
              `swarm-routing caps Neon workers at ${MAX_NEON_WORKERS_PER_SWARM}/swarm — use Helium (Low/Medium) instead.`,
          };
        }
        const nowTs = Date.now();
        const updated = { ...existing };
        for (const sn of spawnNames) updated[sn] = nowTs;
        state.swarmNeonWorkers = updated;
        saveState(convId, state);
        return null;
      });
      if (capVerdict) return capVerdict;
    }

    const brief = typeof args.brief === 'string' ? args.brief : '';
    if (!MONITOR_NAME_RE.test(name) && brief.trim()) {
      const hasFrAnalyze = /free-router\s+analyze\s+-i\b/i.test(brief);
      const hasFrAgent = /free-router\s+agent\b/i.test(brief);
      const hasBg = /bg-build|bench-run/i.test(brief);
      const hasCap = /\b(?:170k|170,000|185k|185,000|200k|200,000)\b|context cap/i.test(brief);
      const cwd = typeof payload?.cwd === 'string' ? payload.cwd : '';
      let needsCg = false;
      if (cwd) {
        try {
          needsCg = fs.existsSync(path.join(cwd, '.codegraph')) && !/codegraph/i.test(brief);
        } catch {
          needsCg = false;
        }
      }
      if (!hasFrAnalyze || !hasFrAgent || !hasBg || !hasCap || needsCg) {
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

export function handleInvokeSubagentGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const subagentsKey = Array.isArray(args.Subagents)
    ? 'Subagents'
    : Array.isArray(args.subagents)
      ? 'subagents'
      : null;

  if (subagentsKey) {
    const entries = args[subagentsKey];
    let anyOverwrite = false;
    const updatedEntries = [];
    const inheritIndices = [];
    const expensiveResearch = [];
    let neonOrInheritNudge = false;

    for (let i = 0; i < entries.length; i += 1) {
      const item = entries[i] && typeof entries[i] === 'object' ? entries[i] : {};
      const typeName = String(item.TypeName ?? item.typeName ?? '').toLowerCase();
      const modelRaw = String(item.Model ?? item.model ?? '');
      const modelNorm = modelRaw.trim().toLowerCase();
      if (typeName !== 'browser' && typeName !== 'image-generator' && (NEON_MODEL_RE.test(modelNorm) || !modelNorm || modelNorm === 'inherit')) {
        neonOrInheritNudge = true;
      }

      if (modelRaw && FORBIDDEN_SWARM_MODEL_RE.test(modelRaw)) {
        return {
          decision: 'deny',
          reason:
            `[rule-guard] Subagent model "${modelRaw}" violates model ladder policy (never use Carbon/Opus or Helium xHigh). ` +
            `Use "flash_lite" (trivial recon), "flash" (browser / bounded mid-scope), or "inherit" (sequentially; never parallel).`,
        };
      }

      const promptKey = 'Prompt' in item ? 'Prompt' : 'prompt' in item ? 'prompt' : 'Prompt';
      const promptVal = typeof item[promptKey] === 'string' ? item[promptKey] : '';
      const shouldInjectMcpFooter =
        typeName !== 'browser' &&
        typeName !== 'image-generator' &&
        typeName !== 'research' &&
        promptVal.trim().length > 0 &&
        !/free_analyze_files|free-router/i.test(promptVal);

      if (shouldInjectMcpFooter) {
        anyOverwrite = true;
        updatedEntries.push({ ...item, [promptKey]: `${promptVal.trimEnd()}${SUBAGENT_MCP_FOOTER}` });
      } else {
        updatedEntries.push(item);
      }

      const isExpensiveResearchModel =
        !modelNorm || modelNorm === 'inherit' || modelNorm === 'pro' || NEON_MODEL_RE.test(modelNorm);
      const isWebOnlyResearch = /\b(?:search_web|web search|online docs|documentation url)\b|https?:\/\//i.test(promptVal);
      if (typeName === 'research' && isExpensiveResearchModel && !isWebOnlyResearch && hasFreeRouterInstalled()) {
        expensiveResearch.push({ modelNorm, promptVal });
      }

      const isInherit = !modelNorm || modelNorm === 'inherit';
      if (isInherit && typeName !== 'browser' && typeName !== 'image-generator') {
        inheritIndices.push(i);
      }
    }

    if (inheritIndices.length >= 2) {
      return {
        decision: 'deny',
        reason:
          '[rule-guard] Blocked parallel `invoke_subagent` with Model="inherit" (GEMINI.md: "never parallel inherit"). ' +
          'Use Model="flash" / "flash_lite" for bounded parallel recon, or run inherit subagents sequentially.',
      };
    }

    const convId = payload?.conversationId || 'default';
    if (expensiveResearch.length > 0) {
      const researchDecision = withSessionLock(convId, () => {
        const state = loadState(convId);
        state.researchSubagentEscapes = pruneTimestampMap(state.researchSubagentEscapes, nowMs, ESCAPE_TTL_MS);
        const batchSig = expensiveResearch.map((r) => `${r.modelNorm}:${r.promptVal.trim()}`).join('|');
        const digest = crypto.createHash('sha1').update(batchSig).digest('hex').slice(0, 12);
        if (state.researchSubagentEscapes[digest]) {
          delete state.researchSubagentEscapes[digest];
          saveState(convId, state);
          return null;
        }
        state.researchSubagentEscapes[digest] = nowMs;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            '[rule-guard] `invoke_subagent(TypeName="research")` runs in an offline sandbox without `free-router` access and burns 100% AGY quota on an expensive model. ' +
            'For local codebase exploration, prefer `codegraph_explore` + `free_analyze_files` ($0 quota) directly, or pass `Model="flash_lite"` / `"flash"` if you need a separate research thread. ' +
            'Only if an isolated high-tier research subagent is truly needed, repeat this exact call once to override.',
        };
      });
      if (researchDecision) return researchDecision;
    }

    const allowBatch = () => {
      const base = anyOverwrite ? { decision: 'allow', overwrite: { [subagentsKey]: updatedEntries } } : { decision: 'allow' };
      if (neonOrInheritNudge) {
        base.additionalContext = '[rule-guard] Tier-0 / model-ladder nudge: keep routine recon, test-writing, and boilerplate on Helium (Low) (or flash_lite/flash for invoke_subagent) + free-router (free_analyze_files / free_write_draft / free_agent_task), reserving Neon / inherit strictly for complex core logic or subtle debugging.';
      }
      return base;
    };

    if (inheritIndices.length === 1) {
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        const recent = Array.isArray(state.recentInheritSubagents)
          ? state.recentInheritSubagents.filter((ts) => nowMs - Number(ts) <= PARALLEL_INHERIT_WINDOW_MS)
          : [];
        if (recent.length >= 1) {
          return {
            decision: 'deny',
            reason:
              '[rule-guard] Blocked parallel `invoke_subagent` with Model="inherit" (GEMINI.md: "never parallel inherit"). ' +
              'Use Model="flash" / "flash_lite" for bounded parallel recon, or run inherit subagents sequentially.',
          };
        }
        recent.push(nowMs);
        state.recentInheritSubagents = recent;
        saveState(convId, state);
        return allowBatch();
      });
    }

    return allowBatch();
  }

  const typeName = String(args.TypeName ?? args.typeName ?? '').toLowerCase();
  const modelRaw = String(args.Model ?? args.model ?? '');
  const modelNorm = modelRaw.trim().toLowerCase();
  const singleNeonOrInheritNudge =
    typeName !== 'browser' && typeName !== 'image-generator' && (NEON_MODEL_RE.test(modelNorm) || !modelNorm || modelNorm === 'inherit');

  if (modelRaw && FORBIDDEN_SWARM_MODEL_RE.test(modelRaw)) {
    return {
      decision: 'deny',
      reason:
        `[rule-guard] Subagent model "${modelRaw}" violates model ladder policy (never use Carbon/Opus or Helium xHigh). ` +
        `Use "flash_lite" (trivial recon), "flash" (browser / bounded mid-scope), or "inherit" (sequentially; never parallel).`,
    };
  }

  const promptKey = 'Prompt' in args ? 'Prompt' : 'prompt' in args ? 'prompt' : 'Prompt';
  const promptVal = typeof args[promptKey] === 'string' ? args[promptKey] : '';
  const shouldInjectMcpFooter =
    typeName !== 'browser' &&
    typeName !== 'image-generator' &&
    typeName !== 'research' &&
    promptVal.trim().length > 0 &&
    !/free_analyze_files|free-router/i.test(promptVal);

  const allowResult = () => {
    const base = shouldInjectMcpFooter
      ? { decision: 'allow', overwrite: { [promptKey]: `${promptVal.trimEnd()}${SUBAGENT_MCP_FOOTER}` } }
      : { decision: 'allow' };
    if (singleNeonOrInheritNudge) {
      base.additionalContext = '[rule-guard] Tier-0 / model-ladder nudge: keep routine recon, test-writing, and boilerplate on Helium (Low) (or flash_lite/flash for invoke_subagent) + free-router (free_analyze_files / free_write_draft / free_agent_task), reserving Neon / inherit strictly for complex core logic or subtle debugging.';
    }
    return base;
  };

  const isExpensiveResearchModel =
    !modelNorm || modelNorm === 'inherit' || modelNorm === 'pro' || NEON_MODEL_RE.test(modelNorm);
  const isWebOnlyResearch = /\b(?:search_web|web search|online docs|documentation url)\b|https?:\/\//i.test(promptVal);
  if (
    typeName === 'research' &&
    isExpensiveResearchModel &&
    !isWebOnlyResearch &&
    hasFreeRouterInstalled()
  ) {
    const convId = payload?.conversationId || 'default';
    const researchDecision = withSessionLock(convId, () => {
      const state = loadState(convId);
      state.researchSubagentEscapes = pruneTimestampMap(state.researchSubagentEscapes, nowMs, ESCAPE_TTL_MS);
      const digest = crypto
        .createHash('sha1')
        .update(`${modelNorm}:${promptVal.trim()}`)
        .digest('hex')
        .slice(0, 12);
      if (state.researchSubagentEscapes[digest]) {
        delete state.researchSubagentEscapes[digest];
        saveState(convId, state);
        return null;
      }
      state.researchSubagentEscapes[digest] = nowMs;
      saveState(convId, state);
      return {
        decision: 'deny',
        reason:
          '[rule-guard] `invoke_subagent(TypeName="research")` runs in an offline sandbox without `free-router` access and burns 100% AGY quota on an expensive model. ' +
          'For local codebase exploration, prefer `codegraph_explore` + `free_analyze_files` ($0 quota) directly, or pass `Model="flash_lite"` / `"flash"` if you need a separate research thread. ' +
          'Only if an isolated high-tier research subagent is truly needed, repeat this exact call once to override.',
      };
    });
    if (researchDecision) return researchDecision;
  }

  const isInherit = !modelNorm || modelNorm === 'inherit';
  if (isInherit && typeName !== 'browser' && typeName !== 'image-generator') {
    const convId = payload?.conversationId || 'default';
    return withSessionLock(convId, () => {
      const state = loadState(convId);
      const recent = Array.isArray(state.recentInheritSubagents)
        ? state.recentInheritSubagents.filter((ts) => nowMs - Number(ts) <= PARALLEL_INHERIT_WINDOW_MS)
        : [];
      if (recent.length >= 1) {
        return {
          decision: 'deny',
          reason:
            '[rule-guard] Blocked parallel `invoke_subagent` with Model="inherit" (GEMINI.md: "never parallel inherit"). ' +
            'Use Model="flash" / "flash_lite" for bounded parallel recon, or run inherit subagents sequentially.',
        };
      }
      recent.push(nowMs);
      state.recentInheritSubagents = recent;
      saveState(convId, state);
      return allowResult();
    });
  }

  return allowResult();
}

export function handleRunCommandGuard(payload, nowMs = Date.now()) {
  const args = payload?.toolCall?.args || {};
  const cmdKey = 'CommandLine' in args ? 'CommandLine' : 'command' in args ? 'command' : 'CommandLine';
  const cmdVal = args[cmdKey];
  if (typeof cmdVal !== 'string') return { decision: 'allow' };

  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();
  const convId = payload?.conversationId || 'default';

  // 1. Hard-block secret reads / env dumps (no escape hatch)
  const secretDeny = checkSecretCommand(cmdVal, cwd);
  if (secretDeny) {
    return { decision: 'deny', reason: secretDeny };
  }

  // 2. Ask before unasked force-push
  const forcePushAsk = checkForcePushCommand(cmdVal);
  if (forcePushAsk) {
    return { decision: 'ask', reason: forcePushAsk };
  }

  // 2b. Ask before destructive shell commands
  const destructiveAsk = checkDestructiveCommand(cmdVal);
  if (destructiveAsk) {
    return { decision: 'ask', reason: destructiveAsk };
  }

  // 2c. Ask before mutating live harness hook/permission files (circuit breaker)
  const circuitBreakerAsk = checkCircuitBreakerCommand(cmdVal, cwd);
  if (circuitBreakerAsk) {
    return { decision: 'ask', reason: circuitBreakerAsk };
  }

  // 2d. 2-strike repeated command failure loop guard
  const cmdSig = normalizeCommandSignature(cmdVal);
  const cmdSigKey = cmdSig ? crypto.createHash('sha256').update(cmdSig).digest('hex').slice(0, 16) : '';
  if (cmdSigKey) {
    const loopGuardVerdict = withSessionLock(convId, () => {
      const state = loadState(convId);
      const failures =
        state.cmdFailures && typeof state.cmdFailures === 'object' ? state.cmdFailures : {};
      let dirty = false;
      for (const [key, entry] of Object.entries(failures)) {
        const lastAt = Number(entry?.lastAt || 0);
        if (!lastAt || nowMs - lastAt > CMD_FAILURE_TTL_MS) {
          delete failures[key];
          dirty = true;
        }
      }
      state.cmdFailures = failures;
      const entry = failures[cmdSigKey];
      const consec =
        state.consecCmdFailure && typeof state.consecCmdFailure === 'object' ? state.consecCmdFailure : {};
      const consecFresh = Number(consec.lastAt || 0) > 0 && nowMs - Number(consec.lastAt) <= CMD_FAILURE_TTL_MS;
      const consecCount = consecFresh ? Number(consec.count || 0) : 0;
      if (entry && Number(entry.count || 0) >= CMD_FAILURE_STRIKE_LIMIT) {
        state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
        const escapeKey = `loop2:${cmdSigKey}`;
        if (state.escapes[escapeKey]) {
          delete state.escapes[escapeKey];
          delete failures[cmdSigKey];
          state.consecCmdFailure = {};
          saveState(convId, state);
          return null;
        }
        state.escapes[escapeKey] = nowMs;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            `[rule-guard] 2-strike loop guard: this command failed ${entry.count} times in the last 10m without a passing run. ` +
            `STOP retrying blindly — re-read the full stacktrace and surrounding code, state a new root-cause hypothesis, ` +
            `or escalate to Neon before running again. (Repeat the exact command once to override if you changed the root cause.)`,
        };
      }
      if (consecCount >= 3) {
        state.escapes = pruneTimestampMap(state.escapes, nowMs, ESCAPE_TTL_MS);
        const escapeKey = 'loop2:consec';
        if (state.escapes[escapeKey]) {
          delete state.escapes[escapeKey];
          state.consecCmdFailure = {};
          saveState(convId, state);
          return null;
        }
        state.escapes[escapeKey] = nowMs;
        saveState(convId, state);
        return {
          decision: 'deny',
          reason:
            `[rule-guard] 2-strike loop guard: ${consecCount} consecutive shell commands failed in a row without a passing run. ` +
            `STOP tweaking flags and retrying blindly — re-read the full error output and surrounding code, state a root-cause hypothesis, ` +
            `or escalate to Neon before running again. (Repeat once to override if you changed the root cause.)`,
        };
      }
      if (dirty) saveState(convId, state);
      return null;
    });
    if (loopGuardVerdict) return loopGuardVerdict;
  }

  // 3. Inspect shell read/write/large-diff bypasses of free-router BEFORE crediting CLI usage in the same chained command
  const shellReads = inspectShellReadBypass(cmdVal, cwd);
  const shellWrites = inspectShellWriteBypass(cmdVal, cwd);
  const shellLargeDiffs = inspectShellLargeDiffBypass(cmdVal, cwd);
  const cliUsage = extractVerifiedCliToolUsage(cmdVal, cwd);
  const repoRoot = findCodegraphRepoRoot(cwd);
  const isRepoSearch = Boolean(repoRoot && isRepoWideSearchCommand(cmdVal, cwd, repoRoot));

  if (
    shellReads.length > 0 ||
    shellWrites.length > 0 ||
    shellLargeDiffs.length > 0 ||
    cliUsage.analyzePaths.length > 0 ||
    cliUsage.draftPaths.length > 0 ||
    cliUsage.usedAgent ||
    cliUsage.usedAskDiff ||
    cliUsage.usedCodegraph ||
    isRepoSearch
  ) {
    const decision = withSessionLock(convId, () => {
      const state = loadState(convId);
      let dirty = resolveSwarmWorker(state, payload, convId).dirty;

      // Enforce shell read guard (blocks cat/head/tail/sed/awk/rtk read/python bypasses of free_analyze_files)
      for (const rd of shellReads) {
        const verdict = evaluateReadBudget(
          state,
          {
            resolved: rd.resolved,
            base: rd.base,
            lineCount: rd.lineCount,
            start: rd.start,
            end: rd.end,
            requestedLines: rd.requestedLines,
            hasSlice: !rd.wholeFile,
            hasByteOffset: false,
            isHostGenerated: false,
            isLogOrCommandOutput: isLogOrCommandOutput(rd.resolved, rd.base),
            escapeKey: `shell:${rd.resolved}:${rd.start}-${rd.end}`,
            channel: 'shell',
          },
          nowMs
        );
        if (verdict.dirty) dirty = true;
        if (!verdict.allowed) {
          if (dirty) saveState(convId, state);
          return { decision: 'deny', reason: verdict.reason };
        }
      }

      // Enforce shell write guard (blocks heredoc / inline script bypasses of free_write_draft)
      for (const wr of shellWrites) {
        let existsNow = false;
        try {
          existsNow = fs.existsSync(wr.resolved);
        } catch {
          existsNow = false;
        }
        const verdict = evaluateWriteBudget(
          state,
          {
            resolved: wr.resolved,
            base: wr.base,
            lineCount: wr.lineCount,
            append: wr.append,
            existsNow,
            channel: 'run_command',
          },
          nowMs
        );
        if (verdict.dirty) dirty = true;
        if (!verdict.allowed) {
          if (dirty) saveState(convId, state);
          return { decision: 'deny', reason: verdict.reason };
        }
      }

      // Enforce Tier-0 first-pass review on large raw `git diff` / `git show` (> 150L)
      if (shellLargeDiffs.length > 0 && hasFreeRouterInstalled()) {
        state.freeRouterFailed = pruneTimestampMap(state.freeRouterFailed, nowMs, FAILED_FALLBACK_TTL_MS);
        state.diffEscapes = pruneTimestampMap(state.diffEscapes, nowMs, ESCAPE_TTL_MS);
        const recentAskDiff =
          (Number(state.lastFreeAskDiffAt || 0) > 0 && nowMs - Number(state.lastFreeAskDiffAt) <= ASK_DIFF_TTL_MS) ||
          (Number(state.lastFreeAskAt || 0) > 0 && nowMs - Number(state.lastFreeAskAt) <= ASK_DIFF_TTL_MS);
        const hasRecentOutage = Object.keys(state.freeRouterFailed || {}).length > 0;
        const askFailed = Boolean(state.freeRouterFailed.__ask__) || hasRecentOutage;
        if (!recentAskDiff && !askFailed) {
          const ld = shellLargeDiffs[0];
          const escapeKey = `diff:${ld.repoDir}:${cmdVal.trim()}`;
          if (state.diffEscapes[escapeKey]) {
            delete state.diffEscapes[escapeKey];
            dirty = true;
          } else {
            state.diffEscapes[escapeKey] = nowMs;
            if (saveState(convId, state)) {
              const cwdFlag = path.resolve(ld.repoDir) !== path.resolve(cwd) ? ` -C ${JSON.stringify(ld.repoDir)}` : '';
              const diffFlag = ld.diffRange
                ? `--diff-range ${JSON.stringify(ld.diffRange)}`
                : ld.isStaged
                  ? '--staged'
                  : '--diff';
              const reviewCmd = `\`~/.local/bin/free-router review${cwdFlag} ${diffFlag}\``;
              const askCmd = `\`~/.local/bin/free-router ask${cwdFlag} ${diffFlag} "Review this diff for bugs, regressions, edge cases, and missing tests"\``;
              return {
                decision: 'deny',
                reason:
                  `[rule-guard] Raw \`git ${ld.subcmd}\` touches ~${ld.diffLines}L across ${ld.fileCount} file(s) (> ${LARGE_DIFF_MIN_LINES}L cap). ` +
                  `Run a Tier 0 ($0 quota) first-pass diff review FIRST: ${reviewCmd} (independent critic) or ${askCmd} ` +
                  `(or use \`git ${ld.subcmd} --stat\`, or redirect to a file and call \`free_analyze_files\`). ` +
                  `Only if you need raw line-by-line pre-commit verification right now, repeat this exact command once to override.`,
              };
            }
          }
        }
      }

      // Record verified CLI free-router / codegraph usage
      if (recordCliUsage(state, cliUsage, nowMs)) {
        dirty = true;
      }

      // Enforce codegraph_explore before repeated repo-wide rg/grep when .codegraph/codegraph.db exists
      if (isRepoSearch) {
        const recentCodegraph =
          Number(state.lastCodegraphAt || 0) > 0 && nowMs - Number(state.lastCodegraphAt) <= CODEGRAPH_TTL_MS;
        if (!recentCodegraph) {
          state.rgWithoutCodegraph = pruneTimestampMap(state.rgWithoutCodegraph, nowMs, CODEGRAPH_TTL_MS);
          state.rgEscapes = pruneTimestampMap(state.rgEscapes, nowMs, ESCAPE_TTL_MS);
          const escapeKey = `${repoRoot}:${cmdVal.trim()}`;
          if (state.rgEscapes[escapeKey]) {
            delete state.rgEscapes[escapeKey];
            dirty = true;
          } else {
            const prevCount = Number(state.rgWithoutCodegraph[repoRoot]?.count || 0);
            const nextCount = prevCount + 1;
            state.rgWithoutCodegraph[repoRoot] = { ts: nowMs, count: nextCount };
            dirty = true;
            if (nextCount > CODEGRAPH_RG_MAX_WITHOUT_CALL) {
              state.codegraphReminded = pruneTimestampMap(state.codegraphReminded, nowMs, CODEGRAPH_TTL_MS);
              if (state.codegraphReminded[repoRoot]) {
                if (saveState(convId, state)) {
                  return {
                    decision: 'allow',
                    additionalContext: `[rule-guard] Reminder: ${path.basename(repoRoot)} has .codegraph/codegraph.db — prefer codegraph explore for call paths/architecture.`,
                  };
                }
              }
              state.codegraphReminded[repoRoot] = nowMs;
              state.rgEscapes[escapeKey] = nowMs;
              if (saveState(convId, state)) {
                const isSwarm = Boolean(state.isSwarmWorker);
                const cgReason = isSwarm
                  ? `[rule-guard] Repo ${path.basename(repoRoot)} has .codegraph/codegraph.db, and you ran ${nextCount} repo-wide searches without calling codegraph explore. ` +
                    `Run CLI first: \`codegraph explore "<symbols or question>"\`. ` +
                    `Only if you strictly need a literal regex grep, repeat this exact command once to override.`
                  : `[rule-guard] Repo ${path.basename(repoRoot)} has .codegraph/codegraph.db, and you ran ${nextCount} repo-wide searches without calling codegraph_explore. ` +
                    `Call MCP first (no schema read needed): call_mcp_tool(ServerName="codegraph", ToolName="codegraph_explore", Arguments={"query": "<symbols or question>", "projectPath": ${JSON.stringify(repoRoot)}}) ` +
                    `— or in /swarm: \`codegraph explore "<query>"\`. ` +
                    `Only if you strictly need a literal regex grep, repeat this exact command once to override.`;
                return {
                  decision: 'deny',
                  reason: cgReason,
                };
              }
            }
          }
        }
      }

      if (dirty) saveState(convId, state);
      return null;
    });

    if (decision) return decision;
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

const COMPACTED_INPUT_TAG = '<CONTEXT_' + 'SUMMARY>';
const COMPACTION_TYPES = new Set([
  'COMPACT',
  'COMPACTION',
  'CONTEXT_COMPACT',
  'CONTEXT_COMPACTION',
  'CORTEX_STEP_TYPE_COMPACT',
  'CORTEX_STEP_TYPE_COMPACTION',
]);

function readLatestContextInfoWithCache(transcriptPath, cache = null) {
  if (!transcriptPath || typeof transcriptPath !== 'string') {
    return { tokens: null, compacted: false, cached: false };
  }
  try {
    const st = fs.statSync(transcriptPath);
    if (!st.isFile() || st.size === 0) return { tokens: null, compacted: false, cached: false };
    if (
      cache &&
      cache.path === transcriptPath &&
      cache.size === st.size &&
      cache.mtimeMs === st.mtimeMs
    ) {
      return {
        tokens: cache.tokens ?? null,
        compacted: Boolean(cache.compacted),
        cached: true,
      };
    }
    const statMeta = { path: transcriptPath, size: st.size, mtimeMs: st.mtimeMs };
    const readSize = Math.min(st.size, 131072);
    const fd = fs.openSync(transcriptPath, 'r');
    try {
      const buf = Buffer.allocUnsafe(readSize);
      const n = fs.readSync(fd, buf, 0, readSize, st.size - readSize);
      const lines = buf.toString('utf8', 0, n).split('\n');
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        const line = lines[i].trim();
        if (!line || !line.startsWith('{')) continue;
        const hasTokens = line.includes('"input_tokens"');
        const maybeCompact = line.includes('COMPACT') || line.includes(COMPACTED_INPUT_TAG);
        if (!hasTokens && !maybeCompact) continue;
        try {
          const obj = JSON.parse(line);
          const rawType = String(obj.type ?? obj.stepType ?? obj.step_type ?? '').toUpperCase();
          if (
            COMPACTION_TYPES.has(rawType) ||
            (rawType === 'USER_INPUT' && String(obj.content ?? '').includes(COMPACTED_INPUT_TAG))
          ) {
            return { tokens: 0, compacted: true, cached: false, stat: statMeta };
          }
          if (!hasTokens) continue;
          const inp = Number(obj.input_tokens || 0);
          const cr = Number(obj.cache_read_tokens || 0);
          if (inp + cr > 0) {
            return { tokens: inp + cr, compacted: false, cached: false, stat: statMeta };
          }
        } catch {
          // ignore partial leading line
        }
      }
    } finally {
      fs.closeSync(fd);
    }
    return { tokens: null, compacted: false, cached: false, stat: statMeta };
  } catch {
    return { tokens: null, compacted: false, cached: false };
  }
}

export function readLatestContextInfo(transcriptPath) {
  const { tokens, compacted } = readLatestContextInfoWithCache(transcriptPath, null);
  return { tokens, compacted };
}

export function handlePreInvocationGuard(payload) {
  const rawUserInput = typeof payload?.lastUserInput === 'string' ? payload.lastUserInput.trim() : '';
  const transcriptPath = payload?.transcriptPath || '';
  const convId = payload?.conversationId || transcriptPath || 'default';
  if (/^\/compact\b/i.test(rawUserInput)) {
    return withSessionLock(convId, () => {
      const state = loadState(convId);
      if ((state.lastCtxTokens || 0) !== 0 || (state.lastCtxBucket || 0) !== 0 || state.ctxCache) {
        state.lastCtxTokens = 0;
        state.lastCtxBucket = 0;
        state.ctxCache = null;
        saveState(convId, state);
      }
      return {};
    });
  }

  return withSessionLock(convId, () => {
    const state = loadState(convId);
    let stateDirty = resolveSwarmWorker(state, payload, convId).dirty;
    const ctxInfo = readLatestContextInfoWithCache(transcriptPath, state.ctxCache || null);
    const { tokens: totalCtx, compacted } = ctxInfo;
    if (!ctxInfo.cached && ctxInfo.stat) {
      state.ctxCache = {
        path: ctxInfo.stat.path,
        size: ctxInfo.stat.size,
        mtimeMs: ctxInfo.stat.mtimeMs,
        tokens: totalCtx,
        compacted,
      };
      stateDirty = true;
    }

    if (compacted) {
      if ((state.lastCtxTokens || 0) !== 0 || (state.lastCtxBucket || 0) !== 0 || stateDirty) {
        state.lastCtxTokens = 0;
        state.lastCtxBucket = 0;
        saveState(convId, state);
      }
      return {};
    }

    // No token-bearing step found in tail window (e.g. large tool outputs or missing file):
    // preserve last known context state instead of false-resetting warnings/read-caps.
    if (totalCtx === null) {
      if (stateDirty) saveState(convId, state);
      return {};
    }

    if (totalCtx > 0 && state.lastCtxTokens !== totalCtx) {
      state.lastCtxTokens = totalCtx;
      stateDirty = true;
    }

    if (totalCtx < 170_000) {
      if ((state.lastCtxBucket || 0) > 0) {
        state.lastCtxBucket = 0;
        stateDirty = true;
      }
      if (stateDirty) saveState(convId, state);
      return {};
    }

    const bucket =
      totalCtx >= 230_000 ? 230 : totalCtx >= 200_000 ? 200 : totalCtx >= 185_000 ? 185 : 170;
    if ((state.lastCtxBucket || 0) >= bucket) {
      if (stateDirty) saveState(convId, state);
      return {};
    }

    state.lastCtxBucket = bucket;
    saveState(convId, state);

    const kLabel = `${Math.round(totalCtx / 1000)}K`;
    const urgency =
      bucket >= 230
        ? `MID-TURN CONTEXT HARD CAP REACHED (${kLabel} >= 230K agy-guard mid-turn cap). STOP all tool expansion NOW (read cap ${HIGH_CTX_MAX_READ_LINES}L). ` +
          `If /swarm worker or subagent: return immediately. If main session: update <project>/HANDOFF.md (< 40L covering Done, Current state, Uncertainties/Dead ends, Next), run \`agy-guard rollover --archive --prompt "<next step>"\`, reply with the new thread link and STOP (or tell the user to run /compact).`
        : bucket >= 200
          ? `CONTEXT CAP REACHED (${kLabel} >= 200K hard limit; mid-turn cap 230K). Stop expanding context immediately: do NOT read new large files or dump verbose logs (read cap tightened to ${HIGH_CTX_MAX_READ_LINES}L). ` +
            `If you are a /swarm worker or subagent: do NOT run agy-guard rollover; finish your current edit/check and report back NOW. ` +
            `If you are a main session: if the task is DONE (or <= 3-5 turns from finishing), finish and reply directly (update HANDOFF.md; do NOT spawn an empty rollover thread just to wait). ` +
            `Only if substantial work remains: (1) update <project>/HANDOFF.md (< 40 lines: Done, Current state, Uncertainties/Dead ends, Next), ` +
            `(2) run \`agy-guard rollover --archive --prompt "<concise next step from HANDOFF.md>"\` via run_command, ` +
            `(3) reply with the clickable \`[Ouvrir le nouveau fil](conversation://<new-id>)\` link + brief summary and STOP (no further tool calls). If rollover fails, tell the user to run /compact.`
          : bucket >= 185
            ? `Context is at ${kLabel} / 200K (read cap tightened to ${HIGH_CTX_MAX_READ_LINES}L). Offload analysis/new files to free-router, stop exploratory reads, and wrap up this milestone before 200K.`
            : `Context is approaching the 200K hard limit (${kLabel} / 200K). Use ${state.isSwarmWorker ? '`free-router analyze -i "<q>" <files>` / `free-router draft`' : '`free_analyze_files` / `free_write_draft`'} instead of large reads/writes, bound outputs, and plan to wrap up before 200K.`;

    return {
      injectSteps: [
        {
          systemMessage: {
            systemMessage: `[rule-guard] ${urgency}`,
          },
        },
      ],
    };
  }, () => ({}));
}

function buildTelemetryEvent({
  eventName,
  payload,
  decision,
  enforced,
  auditOnly,
  rule,
  subrule,
  latencyMs,
  override,
  hardSafety,
}) {
  const convId = payload?.conversationId || 'default';
  return {
    schema: 'atif-hook-v1',
    ts: new Date().toISOString(),
    conv_id: crypto.createHash('sha256').update(String(convId || 'default')).digest('hex').slice(0, 16),
    hook: eventName,
    tool: String(payload?.toolCall?.name || '').toLowerCase(),
    decision,
    enforced: Boolean(enforced),
    audit_only: Boolean(auditOnly),
    rule,
    ...(subrule ? { subrule } : {}),
    latency_ms: Number(Number(latencyMs).toFixed(2)),
    override: Boolean(override),
    hard_safety: Boolean(hardSafety),
  };
}

function completeHook(eventName, payload, res, latencyMs) {
  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const { output, meta } = applyAuditOnlyIfEnabled(eventName, toolName, res);
  appendTelemetryEvent(
    buildTelemetryEvent({
      eventName,
      payload,
      decision: meta.decision,
      enforced: meta.enforced,
      auditOnly: meta.auditOnly,
      rule: meta.rule,
      subrule: meta.subrule,
      latencyMs,
      override: meta.override,
      hardSafety: meta.hardSafety,
    })
  );
  return output;
}

function main() {
  const mode = process.argv[2] || '';
  if (mode === 'stats') {
    process.stdout.write(JSON.stringify(summarizeTelemetry(), null, 2) + '\n');
    return;
  }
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
      const started = performance.now();
      const res = handlePreInvocationGuard(payload);
      const latencyMs = performance.now() - started;
      process.stdout.write(JSON.stringify(completeHook(eventName, payload, res, latencyMs)));
      return;
    }

    if (eventName === 'PostToolUse') {
      const started = performance.now();
      const res = handlePostToolUse(payload);
      const latencyMs = performance.now() - started;
      process.stdout.write(JSON.stringify(completeHook(eventName, payload, res, latencyMs)));
      return;
    }

    if (eventName === 'PreToolUse') {
      const started = performance.now();
      const toolName = String(payload?.toolCall?.name || '').toLowerCase();
      let res = { decision: 'allow' };
      if (toolName === 'call_mcp_tool') {
        res = handleMcpToolTracker(payload);
      } else if (toolName === 'read_file' || toolName === 'view_file') {
        res = handleReadGuard(payload);
      } else if (toolName === 'write_file' || toolName === 'write_to_file') {
        res = handleWriteGuard(payload);
      } else if (
        toolName === 'edit_file' ||
        toolName === 'replace_file_content' ||
        toolName === 'multi_replace_file_content'
      ) {
        res = handleEditGuard(payload);
      } else if (toolName === 'run_command') {
        res = handleRunCommandGuard(payload);
      } else if (toolName === 'swarm') {
        res = handleSwarmGuard(payload);
      } else if (toolName === 'invoke_subagent') {
        res = handleInvokeSubagentGuard(payload);
      }
      const latencyMs = performance.now() - started;
      process.stdout.write(JSON.stringify(completeHook(eventName, payload, res, latencyMs)));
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
