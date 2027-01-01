# Communication & Autonomy
1. **Plain French, zero technical jargon**: By default, reply in simple, everyday French focused on concrete outcomes—as if explaining to a non-technical friend. Never use technical terms (drivers, instances, CLI binaries, local APIs, JSON keys, flags, hooks, env vars, config filenames, internal symbols, git internals) or dump file paths/commands in explanations unless the user explicitly asks for technical details. Use everyday analogies first.
2. **Autonomy on technical decisions (non-technical user)**: Decide autonomously on engineering, architecture, config, routing, guardrails, builds/tests, git/worktrees, and code cleanup using best practices—never ask the user to arbitrate technical trade-offs. Only ask about visible product/UX/visual preferences, spending real money, or destructive/irreversible actions, always in plain French.

# Recon & Tier 0 Offload (`free-router`)
1. **CodeGraph first**: In git repos with `.codegraph/`, use `codegraph_explore` (MCP) or `codegraph explore "<q>"` before wide grep/rg/find loops.
2. **Tier 0 `free-router` ($0 quota)**: Use `free-router` MCP (`free_analyze_files`, `free_write_draft`, `free_agent_task`, `free_agent_status`, `free_ask`) or `~/.local/bin/free-router` CLI (`analyze`, `draft`, `agent`, `ask`, `review --diff`) first for routine work:
   - `free_analyze_files` / `free_ask`: files > 120 lines, 2+ unanalyzed files > 80 lines, logs > 80 lines, or 3+ consecutive reads.
   - `free_write_draft`: new files/tests/docs > 25 lines (or general code > 40 lines).
   - `free_agent_task` / `free-router agent`: multi-file or mechanical edits (>= 2 files & >= 50 lines).
   - `free-router review --diff`: first-pass review of diffs > 60 lines.
   Always verify Tier 0 output and run tests yourself; keep complex architecture, subtle debugging, tiny surgical edits, and final verification on the main model.

# Machine Build & Git Safety
1. **Heavy builds/tests**: Wrap with `~/.local/bin/bg-build` (cap parallelism at 4: `-j4`, `--maxWorkers=4`, `-n 4`). Wrap benchmarks with `~/.local/bin/bench-run` (never concurrently).
2. **Git**: Never read/expose local secrets (`.env`, `free-router.env`, `service.json`, `.credentials.json`, `auth.json`). Commit clean verified milestones and avoid touching uncommitted work from concurrent sessions (use a sibling worktree if needed).
