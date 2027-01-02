// Telemetry, audit-only downgrade, and rule classification helpers for rule-guard.mjs.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const TELEMETRY_MAX_BYTES = 2 * 1024 * 1024;
const TELEMETRY_MAX_BACKUPS = 3;

const RULE_TABLE = [
  [/protected secret|\bsecret\b|env dump|\/proc\/.*environ/i, 'secret', true],
  [/force push/i, 'force_push', true],
  [/destructive|broad recursive permission|pipe-to-shell/i, 'destructive', true],
  [/circuit-breaker/i, 'circuit_breaker', true],
  [/session-lock|lock contention|failed to acquire lock|session state lock/i, 'lock_timeout', true],
  [/2-strike|loop guard/i, 'loop_2strike', false],
  [/free-router review|first-pass diff review|raw `git (?:diff|show)`|large diff/i, 'large_diff', false],
  [/codegraph/i, 'codegraph', false],
  [/free_analyze_files|free-router analyze|whole-file (?:read|shell read)|slice of|shell read|consecutive file reads|cumulative reads|byteoffset|large saved command|narrow.*slices/i, 'read_cap', false],
];

const HARD_SAFETY_PATTERNS = RULE_TABLE.filter(([, , hard]) => hard).map(([re]) => re);

export function getTelemetryPath() {
  if (process.env.RULE_GUARD_TELEMETRY_DISABLE === '1') return '';
  const override = process.env.RULE_GUARD_TELEMETRY_PATH;
  if (typeof override === 'string' && override.trim()) return override;
  return path.join(os.homedir(), '.gemini', 'config', 'rule-guard-telemetry.jsonl');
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
            try { fs.renameSync(`${filePath}.${i}`, `${filePath}.${i + 1}`); } catch {}
          }
          fs.renameSync(filePath, `${filePath}.1`);
        }
      } catch {}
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
    // telemetry is fail-open
  }
}

export function isAuditOnlyMode() {
  return process.env.RULE_GUARD_AUDIT_ONLY === '1' || process.env.RULE_GUARD_AUDIT_ONLY === 'true';
}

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
  for (const [re, name] of RULE_TABLE) {
    if (re.test(reason)) {
      rule = name;
      break;
    }
  }
  if (rule === 'read_cap') {
    subrule = /consecutive file reads/i.test(reason)
      ? 'consecutive'
      : /cumulative reads/i.test(reason)
        ? 'cum_cap'
        : /narrow.*slices/i.test(reason)
          ? 'narrow_multi'
          : 'single_cap';
  } else if (rule === 'other') {
    if (
      tool === 'write_file' || tool === 'write_to_file' ||
      /free_write_draft|free-router draft|creating new file|growing newly-created stub|direct write/i.test(reason)
    ) rule = 'write_cap';
    else if (/edit_file|free_agent_surgical|free_agent_task|free-router agent|surgical override|distinct files/i.test(reason)) rule = 'edit_bulk';
    else if (/swarm-routing|swarm|monitor workers|neon workers/i.test(reason)) rule = 'swarm_guard';
    else if (/invoke_subagent|subagent|flash_lite|parallel `invoke_subagent`/i.test(reason)) rule = 'subagent_guard';
    else if (mode === 'PreInvocation' || res?.injectSteps || /HANDOFF\.md|rollover|context (?:is|cap)|200K|230K/i.test(reason)) rule = 'context_cap';
  }
  return { decision, reason, hardSafety, rule, ...(subrule ? { subrule } : {}), override };
}

export function applyAuditOnlyIfEnabled(mode, toolName, res) {
  const meta = classifyGuardResult(mode, toolName, res);
  const auditOnly = isAuditOnlyMode();
  if (auditOnly && mode === 'PreToolUse' && !meta.hardSafety && (meta.decision === 'deny' || meta.decision === 'ask')) {
    return {
      output: { decision: 'allow' },
      meta: { ...meta, decision: 'allow', enforced: false, auditOnly: true, originalDecision: meta.decision },
    };
  }
  return { output: res, meta: { ...meta, enforced: true, auditOnly } };
}

export function summarizeTelemetry(filePath = getTelemetryPath()) {
  const summary = {
    total: 0, byRule: {}, bySubrule: {}, byDecision: {},
    auditOnlyDowngraded: 0, hardSafetyBlocks: 0, latencyMs: { p50: 0, p95: 0, max: 0 },
  };
  if (!filePath) return summary;
  let raw = '';
  try { raw = fs.readFileSync(filePath, 'utf8'); } catch { return summary; }
  const latencies = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let ev;
    try { ev = JSON.parse(trimmed); } catch { continue; }
    if (!ev || typeof ev !== 'object') continue;
    summary.total += 1;
    const rule = typeof ev.rule === 'string' && ev.rule ? ev.rule : 'unknown';
    summary.byRule[rule] = (summary.byRule[rule] || 0) + 1;
    if (typeof ev.subrule === 'string' && ev.subrule) summary.bySubrule[ev.subrule] = (summary.bySubrule[ev.subrule] || 0) + 1;
    const decision = typeof ev.decision === 'string' && ev.decision ? ev.decision : 'unknown';
    summary.byDecision[decision] = (summary.byDecision[decision] || 0) + 1;
    if (ev.audit_only === true && ev.enforced === false) summary.auditOnlyDowngraded += 1;
    if (ev.hard_safety === true) summary.hardSafetyBlocks += 1;
    const lat = Number(ev.latency_ms);
    if (Number.isFinite(lat) && lat >= 0) latencies.push(lat);
  }
  latencies.sort((a, b) => a - b);
  const pct = (p) => latencies.length ? Number(latencies[Math.min(latencies.length - 1, Math.max(0, Math.ceil((p / 100) * latencies.length) - 1))].toFixed(2)) : 0;
  summary.latencyMs = { p50: pct(50), p95: pct(95), max: latencies.length ? Number(latencies[latencies.length - 1].toFixed(2)) : 0 };
  return summary;
}

export function completeHook(eventName, payload, res, latencyMs) {
  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const convId = payload?.conversationId || 'default';
  const { output, meta } = applyAuditOnlyIfEnabled(eventName, toolName, res);
  appendTelemetryEvent({
    schema: 'atif-hook-v1',
    ts: new Date().toISOString(),
    conv_id: crypto.createHash('sha256').update(String(convId)).digest('hex').slice(0, 16),
    hook: eventName,
    tool: toolName,
    decision: meta.decision,
    enforced: Boolean(meta.enforced),
    audit_only: Boolean(meta.auditOnly),
    rule: meta.rule,
    ...(meta.subrule ? { subrule: meta.subrule } : {}),
    latency_ms: Number(Number(latencyMs).toFixed(2)),
    override: Boolean(meta.override),
    hard_safety: Boolean(meta.hardSafety),
  });
  return output;
}
