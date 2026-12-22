---
name: swarm-routing
description: >-
  Model routing, worker tiering, and KV-cache hygiene policy for active /swarm
  sessions. Load before briefing or spawning /swarm workers.
---

# `/swarm` Routing & Cache-Hygiene Policy

*(Applies automatically whenever `/swarm` is active unless overridden; call `swarm(action="models", all=true)` if exact model IDs are needed.)*

## Coordinator
- Prefer `Neon (High)` — never `Carbon`/`Opus`. If started on `Neon (xHigh)` for a non-extreme task, switch self to `Neon (High)` via `swarm(action="model")`.
- Write tight briefs reminding workers to use `~/.local/bin/free-router` CLI via `run_command` (workers have no `call_mcp_tool`).
- Avoid empty board-poll turns.
- Kill finished `Neon` workers promptly instead of leaving them idle in `swarm_wait` > 3 min (avoids 100K+ KV cache-miss spikes on wake).
- Review final diffs and kill **all** workers (including `monitor`) when done.

## Monitor & Forking
- **Monitor**: skip on short swarms (< ~15 min); when used, pin strictly to `Helium (Low)`.
- **No cross-phase `fork`**: spawn fresh workers from concise briefs instead of `fork`ing large audit workers (avoids 150K+ cache-miss spikes).

## Worker Tier Ladder (Default to `Helium (Low)`; Escalate Only When Justified)
- **`Helium (Low)` *(default)***: `monitor`, `bench`, recon/mapping, log triage, docs, `HANDOFF.md`, dedicated test-writing/boilerplate/lint/simple-integration workers (paired with `free-router draft`). Do **not** escalate these to `Helium (High)`/`Neon` or bundle 400-line test suites inside `Neon` feature workers.
- **`Helium (Medium)` *(or `Helium (High)` for bounded multi-file scope)***: standard bugfixes/features, Phase 1 repo audits (starting with `free-router analyze`), and `integrator` (config parity + merge/build verification).
- **`Neon (Low/Medium)` *(cap ≤ 2 `Neon` workers/swarm)***: complex core logic, non-trivial refactors, subtle debugging, independent `verifier` / security-perf review (offload > 60-line new test files to `free-router draft` or a `Helium (Low)` test worker).
- **`Neon (High/xHigh)`**: coordinator only, or ≤ 1 deep architecture/bug worker (never parallel heavy workers, never `Neon (xHigh)` idling in `swarm_wait`).
