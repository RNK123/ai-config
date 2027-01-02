// Transcript context-window tracking and PreInvocation warnings for rule-guard.mjs.
import fs from 'node:fs';

const COMPACTED_INPUT_TAG = '<CONTEXT_SUMMARY>';
const COMPACTION_TYPES = new Set([
  'COMPACT', 'COMPACTION', 'CONTEXT_COMPACT', 'CONTEXT_COMPACTION',
  'CORTEX_STEP_TYPE_COMPACT', 'CORTEX_STEP_TYPE_COMPACTION',
]);

function readLatestContextInfoWithCache(transcriptPath, cache = null) {
  if (!transcriptPath || typeof transcriptPath !== 'string') return { tokens: null, compacted: false, cached: false };
  try {
    const st = fs.statSync(transcriptPath);
    if (!st.isFile() || st.size === 0) return { tokens: null, compacted: false, cached: false };
    if (cache && cache.path === transcriptPath && cache.size === st.size && cache.mtimeMs === st.mtimeMs) {
      return { tokens: cache.tokens ?? null, compacted: Boolean(cache.compacted), cached: true };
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
          if (COMPACTION_TYPES.has(rawType) || (rawType === 'USER_INPUT' && String(obj.content ?? '').includes(COMPACTED_INPUT_TAG))) {
            return { tokens: 0, compacted: true, cached: false, stat: statMeta };
          }
          if (!hasTokens) continue;
          const total = Number(obj.input_tokens || 0) + Number(obj.cache_read_tokens || 0);
          if (total > 0) return { tokens: total, compacted: false, cached: false, stat: statMeta };
        } catch {}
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

function resetContextState(state, clearCache = false) {
  const changed = (state.lastCtxTokens || 0) !== 0 || (state.lastCtxBucket || 0) !== 0 || (clearCache && Boolean(state.ctxCache));
  state.lastCtxTokens = 0;
  state.lastCtxBucket = 0;
  if (clearCache) state.ctxCache = null;
  return changed;
}

export function createPreInvocationGuard({ loadState, saveState, withSessionLock, resolveSwarmWorker }) {
  return function handlePreInvocationGuard(payload) {
    const rawUserInput = typeof payload?.lastUserInput === 'string' ? payload.lastUserInput.trim() : '';
    const transcriptPath = payload?.transcriptPath || '';
    const convId = payload?.conversationId || transcriptPath || 'default';
    if (/^\/compact\b/i.test(rawUserInput)) {
      return withSessionLock(convId, () => {
        const state = loadState(convId);
        if (resetContextState(state, true)) saveState(convId, state);
        return {};
      });
    }

    return withSessionLock(convId, () => {
      const state = loadState(convId);
      let stateDirty = resolveSwarmWorker(state, payload, convId).dirty;
      const ctxInfo = readLatestContextInfoWithCache(transcriptPath, state.ctxCache || null);
      const { tokens: totalCtx, compacted } = ctxInfo;
      if (!ctxInfo.cached && ctxInfo.stat) {
        state.ctxCache = { ...ctxInfo.stat, tokens: totalCtx, compacted };
        stateDirty = true;
      }
      if (compacted) {
        if (resetContextState(state, false) || stateDirty) saveState(convId, state);
        return {};
      }
      if (totalCtx === null) {
        if (stateDirty) saveState(convId, state);
        return {};
      }
      if (totalCtx > 0 && state.lastCtxTokens !== totalCtx) {
        state.lastCtxTokens = totalCtx;
        stateDirty = true;
      }
      if (totalCtx < 170_000) {
        if ((state.lastCtxBucket || 0) > 0) { state.lastCtxBucket = 0; stateDirty = true; }
        if (stateDirty) saveState(convId, state);
        return {};
      }
      const bucket = totalCtx >= 230_000 ? 230 : totalCtx >= 200_000 ? 200 : totalCtx >= 185_000 ? 185 : 170;
      if ((state.lastCtxBucket || 0) >= bucket) {
        if (stateDirty) saveState(convId, state);
        return {};
      }
      state.lastCtxBucket = bucket;
      saveState(convId, state);

      const kLabel = `${Math.round(totalCtx / 1000)}K`;
      const urgency =
        bucket >= 230
          ? `MID-TURN CONTEXT HARD CAP REACHED (${kLabel} >= 230K agy-guard mid-turn cap). STOP all tool expansion NOW. ` +
            `If /swarm worker or subagent: return immediately. If main session: update <project>/HANDOFF.md (< 40L covering Done, Current state, Uncertainties/Dead ends, Next), run \`agy-guard rollover --archive --prompt "<next step>"\`, reply with the new thread link and STOP (or tell the user to run /compact).`
          : bucket >= 200
            ? `CONTEXT CAP REACHED (${kLabel} >= 200K hard limit; mid-turn cap 230K). Stop expanding context immediately: do NOT read new large files or dump verbose logs. ` +
              `If you are a /swarm worker or subagent: do NOT run agy-guard rollover; finish your current edit/check and report back NOW. ` +
              `If you are a main session: if the task is DONE (or <= 3-5 turns from finishing), finish and reply directly (update HANDOFF.md; do NOT spawn an empty rollover thread just to wait). ` +
              `Only if substantial work remains: (1) update <project>/HANDOFF.md (< 40 lines: Done, Current state, Uncertainties/Dead ends, Next), ` +
              `(2) run \`agy-guard rollover --archive --prompt "<concise next step from HANDOFF.md>"\` via run_command, ` +
              `(3) reply with the clickable \`[Ouvrir le nouveau fil](conversation://<new-id>)\` link + brief summary and STOP (no further tool calls). If rollover fails, tell the user to run /compact.`
            : bucket >= 185
              ? `Context is at ${kLabel} / 200K. Offload analysis/new files to free-router, stop exploratory reads, and wrap up this milestone before 200K.`
              : `Context is approaching the 200K hard limit (${kLabel} / 200K). Use ${state.isSwarmWorker ? '`free-router analyze -i "<q>" <files>` / `free-router draft`' : '`free_analyze_files` / `free_write_draft`'} instead of large reads/writes, bound outputs, and plan to wrap up before 200K.`;

      return { injectSteps: [{ systemMessage: { systemMessage: `[rule-guard] ${urgency}` } }] };
    }, () => ({}));
  };
}
