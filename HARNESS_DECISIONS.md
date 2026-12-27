# Harness Decisions & Workaround Registry (Self-Improvement Memory)

Log of **what broke → what rule/guard was added → when to delete it**. Review and prune entries after major model or harness upgrades (keeping rules without their cause degrades newer models).

| ID | Added | Target | Observed Failure (Symptom) | Rule / Guard Applied | Prune Condition |
|---|---|---|---|---|---|
| `groq-8k-tpm` | 2026-12 | Groq (`opencode`/`dsh`) | Subagent prompts (~9.5K tok) hit HTTP 413 against 7–8K TPM limit | Banned in OpenCode subagents; <15 KB / 0 tool loops in `dsh` | Remove if Groq free TPM ≥ 32K |
| `zen-go-429` | 2026-12 | Zen (`opencode/*-free`) | Workspace `FreeLimitGoActiveError` 429 triggered rapidly while OpenCode Go active | Single workers default to 0%-quota Go / `inferaft`; Zen free failover-only | Remove if Zen decouples free limit from Go |
| `deepseek-peak-x2` | 2026-12 | DeepSeek on `opencode-go` | Weekday `01–04` & `06–10 UTC` burn ×2 Go quota | Peak multiplier in `dynamic-routes.json` steers to `muse-ember-1.1` / off-quota Go | Remove if OpenCode Go drops peak multipliers |
| `low-rpm-free` | 2026-12 | `apinex` / `routeway` | Shared 5 RPM (and 62K ctx on Routeway) causes cascading 429s under concurrency | Max 1 active worker, 1–3 turns, <40K prompt on Routeway | Remove if provider RPM ≥ 20 |
| `high-ctx-130k` | 2026-12 | Antigravity (`rule-guard`) | Large file reads after 130K push sessions rapidly to 200K rollover cap | Tighten read caps (`110L`/`130L`) at `HIGH_CTX_THRESHOLD=130K` | Re-evaluate via `rule-guard.mjs stats` if cache/cap changes |
| `swarm-model-caps` | 2026-12 | `/swarm` (`rule-guard`) | Uncapped `Neon` / `Carbon` / `Helium-xHigh` workers burned 5h quota fast | Cap ≤2 `Neon` workers, ban `Carbon`/`Opus`/`Helium-xHigh`, pin `monitor` to `helium-low` | Re-evaluate when AGY quota tiers or model names change |
| `rule-guard-2strike` | 2026-12 | Antigravity (`rule-guard`) | Agents retried identical failing shell commands blindly without re-reading stacktrace | `PostToolUse` tracks per-command failure streaks; 3rd identical run pauses once | Tune `CMD_FAILURE_STRIKE_LIMIT` from telemetry |
| `circuit-breaker-ask` | 2026-12 | Live hooks/plugins | Agents could silently edit their own live hooks/permissions | Direct edits/writes to live hooks/plugins/git-hooks require explicit `ask` approval | Permanent safety invariant — never auto-prune |
| `failed-run-billing` | 2026-12 | `free-router` | Slow timeouts/failed fallbacks were invisible in success-only latency/token stats | Track `err_s`, `err_tok`, `p95_s`, `max_s`, `wasted_time_ratio` in `router.py`/`symbiosis.py` | Permanent observability invariant |
| `pre-push-verify` | 2026-12 | `ai-config` Git pushes | Markdown-only `ai-config-verify` rule was skippable in long contexts | Deterministic `git-hooks/pre-push` runs `verify-stack.py` + `export-sync.py --scan-only` | Permanent safety invariant |
| `handoff-uncertainty` | 2026-12 | `HANDOFF.md` / compaction | Rollover summaries dropped hedging ("probably"), turning hunches into false certainty | Require explicit **Uncertainties/Dead ends** section in `HANDOFF.md` + rollover prompt | Permanent context-hygiene invariant |
