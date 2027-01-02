---
name: swarm-routing
description: >-
  Model routing, worker tiers and context hygiene for active /swarm sessions.
  Load before briefing or spawning /swarm workers.
---

# `/swarm`: which model does what

Applies whenever `/swarm` is active. `swarm(action="models", all=true)` gives the exact model names.

## Coordinator
- You are the coordinator, the brain: plan, split the work, brief the workers, review what comes back and keep the final answer. Workers execute; do not do their work yourself.
- Keep the model and reasoning level the user chose, unless they ask otherwise or it runs out of quota.
- Before spawning authors: `git pull --ff-only` if the tree is clean. Before concluding: review the final diff, commit and push what is verified, update `HANDOFF.md`, stop every worker.
- Briefs receive the working rules by themselves (free models first, code map, builds, context limit). Add only what is specific to the task.
- When two workers or more edit or build: `workspace: "share"`, or leave full builds and tests to one `bench` or `integrator` worker.
- No empty turns watching the board. Stop a worker as soon as it is done, a `Neon` one within 3 minutes.
- Start new workers from a short brief instead of `fork`ing one that has read a lot: a fork pays for its whole context again.
- No `monitor` on a swarm under an hour, even though `native_swarm` asks for one. For unattended hours, one on `Helium (Low)`.

## Who does the work
The coordinator keeps design, subtle bugs, integration and the final check; workers do the execution. Choose the cheapest tier that does the job:
1. **Free models** (`~/.local/bin/free-router`): reading, questions, new files, tests, mechanical edits, first review. Always the first choice.
2. **`Helium (Low)`**: the default worker (docs, configs, small edits, tests, `monitor`, `bench`, and routine work when free models fail).
3. **`Helium (Medium)`**: step-up only for real logic, multi-file features, deep audits or `integrator`. Prefer it to `Helium (High)`. (`Hydrogen` only as fallback when `Helium` is unavailable.)
4. **`Neon (Low/Medium)`**: complex logic, subtle bugs, independent `verifier`. Two at most per swarm, never for routine reading, tests or boilerplate.
5. **`Neon (High)`**: one at most, for a deep design or bug question. **`Neon (xHigh)`**: the coordinator only.

Never Carbon, Opus, `Helium (xHigh)` or `Hydrogen (xHigh)`. Never paid Infron models; OpenRouter paid models only as a last resort for a final review.
