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
- **Start & finish hygiene**: On repos with `origin` and a clean tracked tree, run `git pull --ff-only` before spawning authors. Before concluding, review final `git diff`, commit/push verified milestones, update `<project>/HANDOFF.md` (< 40 lines), and kill **all** workers (including `monitor` and `bench`).
- **Briefs (ALL phases — audits, editors, AND `verifier`)**: Give exact Tier 0 CLI syntax (`~/.local/bin/free-router analyze -i "<q>" <files...>` for > 250L files/logs or ≥ 2 files > 200L; `~/.local/bin/free-router draft -o <out> -i "<spec>" -c <refs...>` for > 60L draftable / > 100L general new files), `codegraph explore "<q>"` first if `.codegraph/` exists, `~/.local/bin/bg-build` (serialized via exclusive lock, cap `-j4`/`--maxWorkers=4`) / `~/.local/bin/bench-run`, and stay under the **200K** context cap (read cap tightens to 140L at 185K).
- **Workspaces & build serialization**: Use `workspace: "share"` when ≥ 2 workers edit or build concurrently, or centralize full builds/tests on `bench`/`integrator` so workers do not fight for CPU/IO.
- Avoid empty board-poll turns.
- Kill finished workers promptly (`Neon` workers before 3 min idle; `integrator` once merged) instead of leaving them idling in `swarm_wait`.

## Monitor & Forking
- **Monitor**: skip on short swarms (< ~15 min); when used, pin strictly to `Helium (Low)`.
- **No cross-phase `fork`**: spawn fresh workers from concise briefs instead of `fork`ing large audit workers (avoids 150K+ cache-miss spikes).

## Worker Tier Ladder (Default to `Helium (Low)`; Escalate Only When Justified)
- **`Helium (Low)` *(default)***: `monitor`, `bench`, recon/mapping, log triage, docs, `HANDOFF.md`, dedicated test-writing/boilerplate/lint/simple-integration workers (paired with `free-router draft`). Do **not** escalate these to `Helium (High)`/`Neon` or bundle 400-line test suites inside `Neon` feature workers.
- **`Helium (Medium)` *(or `Helium (High)` for bounded multi-file scope)***: standard bugfixes/features, Phase 1 repo audits (starting with `free-router analyze`), and `integrator` (config parity + merge/build verification).
- **`Neon (Low/Medium)` *(cap ≤ 2 `Neon` workers/swarm)***: complex core logic, non-trivial refactors, subtle debugging, independent `verifier` / security-perf review (offload > 60-line new test files to `free-router draft` or a `Helium (Low)` test worker).
- **`Neon (High/xHigh)`**: coordinator only, or ≤ 1 deep architecture/bug worker (never parallel heavy workers, never `Neon (xHigh)` idling in `swarm_wait`).
