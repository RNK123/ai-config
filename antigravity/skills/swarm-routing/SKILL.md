---
name: swarm-routing
description: >-
  Model routing, worker tiering, and KV-cache hygiene policy for active /swarm
  sessions. Load before briefing or spawning /swarm workers.
---

# `/swarm` Routing & Cache-Hygiene Policy

*(Applies automatically whenever `/swarm` is active unless overridden; call `swarm(action="models", all=true)` if exact model IDs are needed.)*

## Coordinator
- **Never switch your own model or reasoning level** via `swarm(action="model")` unless the user explicitly asks or your current model hits quota/capacity exhaustion (keep whatever model/reasoning level the user selected).
- **Start & finish hygiene**: On repos with `origin` and a clean tracked tree, run `git pull --ff-only` before spawning authors. Before concluding, review final `git diff`, commit/push verified milestones, update `<project>/HANDOFF.md` (< 40 lines), and kill **all** workers (including `monitor` and `bench`).
- **Briefs (ALL phases — audits, editors, AND `verifier`)**: Mandate maximum Tier 0 (`~/.local/bin/free-router`) offloading without lowering quality:
  - **Phase 1 audits**: batch files into `~/.local/bin/free-router analyze -i "<q>" <files...>` (> 120L files, logs > 80L, ≥ 2 files > 80L, or 3+ consecutive file reads) and use `free-router ask` for code Q&A; ask follow-ups instead of dumping > 140L slices directly.
  - **Phase 2 authors/fixers**: use `~/.local/bin/free-router draft -o <out> -i "<spec>" -c <refs...>` for new files (> 25L tests/docs/scripts, > 40L general) and test-file edits > 25L, AND default `~/.local/bin/free-router agent -w "<worktree>" -T "<spec>"` for multi-file edits (`>=2 files & >=50L`, or `>=3 files & >=40L`; max 1 surgical override, no 15m blanket bypass), refactors, test suites, or doc updates (CLI agent has no 3-min MCP cap; review `git diff` + fix subtle edge cases + run tests).
  - **Phase 3 `verifier`**: run a Tier-0 first-pass diff review via `~/.local/bin/free-router ask --diff-range <base>..HEAD "<review prompt>"` (or `free-router review --diff-range <base>..HEAD`; threshold > 60L) BEFORE reading targeted slices.
  - Include `codegraph explore "<q>"` first if `.codegraph/` exists, `~/.local/bin/bg-build` (serialized via exclusive lock, cap `-j4`/`--maxWorkers=4`) / `~/.local/bin/bench-run`, and stay under the **200K** context cap (read caps tighten to 80L/100L from 100K context).
- **Workspaces & build serialization**: Use `workspace: "share"` when ≥ 2 workers edit or build concurrently, or centralize full builds/tests on `bench`/`integrator` so workers do not fight for CPU/IO.
- Avoid empty board-poll turns.
- Kill finished workers promptly (`Neon` workers before 3 min idle; `integrator` once merged) instead of leaving them idling in `swarm_wait`.

## Monitor & Forking
- **Monitor**: **Skip `monitor` by default on normal swarms (< ~60 min)** — this overrides `native_swarm`'s always-add-monitor instruction. Only add `monitor` (strictly `Helium (Low)`) if the user explicitly asks or for unattended multi-hour/overnight swarms.
- **No cross-phase `fork`**: spawn fresh workers from concise briefs instead of `fork`ing large audit workers (avoids 150K+ cache-miss spikes).

## Worker Tier Ladder (Default to `free-router` Tier 0; Escalate Only When Justified)
- **Tier 0 `free-router` default ($0)**: offload reads/audits/Q&A (`analyze`/`ask`, > 120L files, > 80L logs, 2+ files > 80L), new files/test edits (`draft`, > 25L), multi-file edits (`agent`, >= 2 files & >= 50L or >= 3 files & >= 40L), and > 60L diff reviews (`review --diff`) before escalating worker tiers; use Gemini/Helium only when free-router fails, is degraded, or the task needs AGY-specific work.
- **Model budget rules**: never use paid Infron models or touch Infron credits — `infron/...:free` ($0) only; OpenRouter paid is strictly last-resort (`reviewer` escalation only, $5 cap, never auto-picked).
- **`Helium (Low)` *(fallback worker, not first choice)***: `monitor`, `bench`, and work that must run in the Antigravity swarm after free-router CLI/agent is unavailable or fails (still paired with `free-router analyze` / `draft` / `agent`). Do **not** escalate these to `Helium (High)`/`Neon` or bundle 400-line test suites inside `Neon` feature workers.
- **`Helium (Medium)` *(prefer over `Helium (High)` when `free-router` handles heavy reading/drafting/bulk edits)***: standard bugfixes/features, Phase 1 repo audits (starting with `free-router analyze`), and `integrator` (config parity + merge/build verification).
- **`Neon (Low/Medium)` *(cap ≤ 2 `Neon` workers/swarm)***: complex core logic, non-trivial refactors, subtle debugging, independent `verifier` / security-perf review (start with `free-router ask --diff-range` / `analyze`; offload > 45L new test files to `free-router draft` or a `Helium (Low)` test worker).
- **`Neon (High)`**: ≤ 1 deep architecture/bug worker (never parallel heavy workers). **`Neon (xHigh)`** is **coordinator-only** (never spawn or switch workers to `Neon (xHigh)`).
- **`Neon` cap**: ≤ 2 active `Neon` workers per swarm, reserved for complex core logic / subtle debugging / independent review — never routine recon, test-writing, or boilerplate.
