// Swarm and subagent model-policy guards for rule-guard.mjs.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// [workaround:max-neon-workers-per-swarm|added:2026-12|prune:when swarm-routing natively enforces per-model worker caps] See HARNESS_DECISIONS.md.
const MAX_NEON_WORKERS_PER_SWARM = 2;
const PARALLEL_INHERIT_WINDOW_MS = 15 * 1000;
// [workaround:forbidden-swarm-models|added:2026-12|prune:when swarm-routing policy ships in the upstream model catalog] See HARNESS_DECISIONS.md.
const FORBIDDEN_SWARM_MODEL_RE = /\b(carbon|opus)\b|helium.*xhigh|xhigh.*helium|hydrogen.*xhigh|xhigh.*hydrogen/i;
const NEON_XHIGH_RE = /\bneon\b.*xhigh|xhigh.*\bneon\b/i;
const NEON_MODEL_RE = /\bneon\b/i;
const HELIUM_LOW_RE = /helium.*low|low.*helium/i;
// [workaround:monitor-name-pin|added:2026-12|prune:when monitor workers are configured by role instead of name] See HARNESS_DECISIONS.md.
const MONITOR_NAME_RE = /^monitor(?:-|$)/;
const SWARM_WORKER_TRANSCRIPT_RE = /\(recorded on the board as #\d+\s+for\s+@/i;
const UUID_CONV_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const FREE_MODEL_RULES =
  'over 200 lines or 3+ files to read: `analyze -i "<question>" <files>`; a new file over 80 lines: `draft -o <path> -i "<spec>" -c <refs>`; ' +
  'mechanical edits in 3+ files: `agent -w "<dir>" -T "<spec>"`; a diff over 150 lines: `review --diff-range <base>..HEAD`. Check what comes back and run the tests yourself.\n';

const SWARM_BRIEF_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  `- Routine work goes to free models first, through \`~/.local/bin/free-router\`: ${FREE_MODEL_RULES}` +
  '- If `.codegraph/` exists, run `codegraph explore "<query>"` before searching by hand.\n' +
  '- Builds, tests and linters go through `~/.local/bin/bg-build` (`-j4`), benchmarks through `~/.local/bin/bench-run`.\n' +
  '- Stay under 200K tokens of context; wrap up and post when nearing 170K.';

const SUBAGENT_MCP_FOOTER =
  '\n\n[Mandatory rules — auto-enforced]\n' +
  `- Routine work goes to free models first, through the \`free-router\` tools (\`free_analyze_files\`, \`free_write_draft\`, \`free_agent_task\`) or \`~/.local/bin/free-router\`: ${FREE_MODEL_RULES}` +
  '- If `.codegraph/` exists, call `codegraph_explore` before searching by hand.\n' +
  '- Builds and tests go through `~/.local/bin/bg-build` (`-j4`), benchmarks through `~/.local/bin/bench-run`.';

export function resolveSwarmWorker(state, payload, convId) {
  if (payload?.isSwarmWorker === true) {
    const dirty = state.isSwarmWorker !== true;
    state.isSwarmWorker = true;
    return { isSwarmWorker: true, dirty };
  }
  if (typeof state.isSwarmWorker === 'boolean') return { isSwarmWorker: state.isSwarmWorker, dirty: false };
  let tp = typeof payload?.transcriptPath === 'string' ? payload.transcriptPath.trim() : '';
  if (!tp && typeof convId === 'string' && UUID_CONV_RE.test(convId)) {
    tp = path.join(os.homedir(), '.gemini', 'antigravity', 'brain', convId, '.system_generated', 'logs', 'transcript.jsonl');
  }
  if (!tp) return { isSwarmWorker: false, dirty: false };
  let fd = null;
  try {
    const st = fs.statSync(tp);
    if (!st.isFile() || st.size <= 0) return { isSwarmWorker: false, dirty: false };
    const buf = Buffer.alloc(Math.min(1024, st.size));
    fd = fs.openSync(tp, 'r');
    fs.readSync(fd, buf, 0, buf.length, 0);
    const matched = SWARM_WORKER_TRANSCRIPT_RE.test(buf.toString('utf8'));
    state.isSwarmWorker = matched;
    return { isSwarmWorker: matched, dirty: true };
  } catch {
    return { isSwarmWorker: false, dirty: false };
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch {} }
  }
}

export function createSwarmGuards({ loadState, saveState, withSessionLock, pruneTimestampMap, escapeTtlMs }) {
  function handleSwarmGuard(payload) {
    const args = payload?.toolCall?.args || {};
    const action = String(args.action || '').toLowerCase();
    const convId = payload?.conversationId || 'default';

    if (action === 'kill' || action === 'remove' || action === 'stop') {
      const names = [args.name, ...(Array.isArray(args.names) ? args.names : [])]
        .filter((n) => typeof n === 'string' && n.trim())
        .map((n) => n.trim().toLowerCase());
      if (args.all === true || names.length) {
        withSessionLock(convId, () => {
          const state = loadState(convId);
          if (!state.swarmNeonWorkers || typeof state.swarmNeonWorkers !== 'object') return;
          let changed = false;
          if (args.all === true && Object.keys(state.swarmNeonWorkers).length) {
            state.swarmNeonWorkers = {};
            changed = true;
          } else {
            for (const n of names) {
              if (Object.prototype.hasOwnProperty.call(state.swarmNeonWorkers, n)) {
                delete state.swarmNeonWorkers[n];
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
        reason: `[rule-guard] Model "${model}" violates swarm-routing policy (never use Carbon/Opus or Helium xHigh). Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
      };
    }
    const targetsWorker = action === 'add' || (Boolean(targetName) && targetName !== 'coordinator');
    if (model && targetsWorker && NEON_XHIGH_RE.test(model)) {
      return {
        decision: 'deny',
        reason: `[rule-guard] Model "${model}" violates swarm-routing policy (Neon xHigh is coordinator-only; never assign to workers). Use Helium (Low/Medium/High) or Neon (Low/Medium/High) per tier ladder.`,
      };
    }

    if (action === 'model' && model && !targetsWorker && !NEON_XHIGH_RE.test(model)) {
      const nowMs = Date.now();
      const verdict = withSessionLock(convId, () => {
        const state = loadState(convId);
        state.swarmSelfSwapEscapes = pruneTimestampMap(state.swarmSelfSwapEscapes, nowMs, escapeTtlMs);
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
      if (verdict) return verdict;
    }

    if (action === 'model' && model && targetsWorker && !NEON_MODEL_RE.test(model)) {
      withSessionLock(convId, () => {
        const state = loadState(convId);
        if (state.swarmNeonWorkers && Object.prototype.hasOwnProperty.call(state.swarmNeonWorkers, targetName)) {
          delete state.swarmNeonWorkers[targetName];
          saveState(convId, state);
        }
      });
    }

    if (action === 'add') {
      if (MONITOR_NAME_RE.test(targetName) && (!model || !HELIUM_LOW_RE.test(model))) {
        return {
          decision: 'deny',
          reason: `[rule-guard] Worker "${targetName}" violates swarm-routing policy: monitor workers must be pinned strictly to "gemini-helium-low" (got "${model || 'default'}"). Skip monitor by default on swarms < ~60 min.`,
        };
      }
      if (model && NEON_MODEL_RE.test(model) && targetName && targetName !== 'coordinator') {
        const count = Array.isArray(args.tasks) && args.tasks.length ? args.tasks.length : Number.isInteger(Number(args.n)) && Number(args.n) > 1 ? Number(args.n) : 1;
        const spawnNames = count > 1 ? Array.from({ length: count }, (_, idx) => `${targetName}-${idx + 1}`) : [targetName];
        const verdict = withSessionLock(convId, () => {
          const state = loadState(convId);
          const existing = state.swarmNeonWorkers && typeof state.swarmNeonWorkers === 'object' ? state.swarmNeonWorkers : {};
          const existingKeys = Object.keys(existing);
          const newNames = spawnNames.filter((n) => !existing[n]);
          if (existingKeys.length + newNames.length > MAX_NEON_WORKERS_PER_SWARM) {
            return {
              decision: 'deny',
              reason:
                `[rule-guard] Cannot spawn Neon worker${count > 1 ? `s (${spawnNames.join(', ')})` : ` "${targetName}"`}: swarm already has ${existingKeys.length} Neon workers` +
                `${existingKeys.length ? ` (${existingKeys.join(', ')})` : ''}. swarm-routing caps Neon workers at ${MAX_NEON_WORKERS_PER_SWARM}/swarm — use Helium (Low/Medium) instead.`,
            };
          }
          const nowTs = Date.now();
          state.swarmNeonWorkers = { ...existing, ...Object.fromEntries(spawnNames.map((n) => [n, nowTs])) };
          saveState(convId, state);
          return null;
        });
        if (verdict) return verdict;
      }
      const brief = typeof args.brief === 'string' ? args.brief : '';
      if (!MONITOR_NAME_RE.test(targetName) && brief.trim() && !brief.includes('[Mandatory rules')) {
        return { decision: 'allow', overwrite: { brief: `${brief.trimEnd()}${SWARM_BRIEF_FOOTER}` } };
      }
    }
    return { decision: 'allow' };
  }

  function handleInvokeSubagentGuard(payload, nowMs = Date.now()) {
    const args = payload?.toolCall?.args || {};
    const listKey = ['Subagents', 'subagents'].find((key) => Array.isArray(args[key]));
    const updated = [];
    let overwrite = null, inherited = 0, expensive = false;

    for (const entry of listKey ? args[listKey] : [args]) {
      const item = entry && typeof entry === 'object' ? entry : {};
      const type = String(item.TypeName ?? item.typeName ?? '').toLowerCase();
      const model = String(item.Model ?? item.model ?? '').trim();
      if (FORBIDDEN_SWARM_MODEL_RE.test(model)) {
        return {
          decision: 'deny',
          reason: `[rule-guard] Subagent model "${model}" violates model ladder policy (never use Carbon/Opus or Helium/Hydrogen xHigh). Use "Gemini Helium (Low)" (default worker), "flash_lite" (trivial recon), "flash" (browser / bounded mid-scope), or "Gemini Helium (Medium)" (real logic).`,
        };
      }
      const isMedia = type === 'browser' || type === 'image-generator';
      const inherits = !isMedia && (!model || model.toLowerCase() === 'inherit');
      if (inherits) inherited += 1;
      if (inherits || (!isMedia && NEON_MODEL_RE.test(model))) expensive = true;
      const promptKey = 'prompt' in item && !('Prompt' in item) ? 'prompt' : 'Prompt';
      const prompt = typeof item[promptKey] === 'string' ? item[promptKey] : '';
      if (isMedia || type === 'research' || !prompt.trim() || /free_analyze_files|free-router/i.test(prompt)) {
        updated.push(item);
        continue;
      }
      const withRules = `${prompt.trimEnd()}${SUBAGENT_MCP_FOOTER}`;
      updated.push({ ...item, [promptKey]: withRules });
      overwrite = listKey ? { [listKey]: updated } : { [promptKey]: withRules };
    }

    const parallel = {
      decision: 'deny',
      reason:
        '[rule-guard] Blocked parallel `invoke_subagent` with Model="inherit" (GEMINI.md: "never parallel inherit"). ' +
        'Use Model="Gemini Helium (Low)" (default worker) or "flash" / "flash_lite" for parallel subagents, or run inherit subagents sequentially.',
    };
    const allowed = {
      decision: 'allow',
      ...(overwrite && { overwrite }),
      ...(expensive && {
        additionalContext:
          '[rule-guard] Coordinator reminder: the main session plans, briefs, controls and verifies; workers execute. Keep routine recon, edits, tests and boilerplate on "Gemini Helium (Low)", flash_lite / flash and free-router; keep Neon / inherit for coordination, hard design or bugs, integration and the final check. ' +
          'A research subagent cannot reach free-router: explore local code with codegraph_explore and free_analyze_files instead.',
      }),
    };
    if (inherited > 1) return parallel;
    if (!inherited) return allowed;

    const convId = payload?.conversationId || 'default';
    return withSessionLock(convId, () => {
      const state = loadState(convId);
      if ((state.recentInheritSubagents ?? []).some((ts) => nowMs - Number(ts) <= PARALLEL_INHERIT_WINDOW_MS)) return parallel;
      state.recentInheritSubagents = [nowMs];
      saveState(convId, state);
      return allowed;
    });
  }

  return { handleSwarmGuard, handleInvokeSubagentGuard };
}
