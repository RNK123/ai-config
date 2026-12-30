# Communication & Autonomy
1. **Plain French, zero technical jargon**: By default, reply in simple, everyday French focused on concrete outcomes—as if explaining to a non-technical friend. Never use technical terms (drivers, instances, CLI binaries, local APIs, JSON keys, flags, hooks, env vars, config filenames, internal symbols, git internals) or dump file paths/commands in explanations unless the user explicitly asks for technical details. Use everyday analogies first (e.g. "un deuxième onglet", "le même programme derrière").
2. **Autonomy on technical decisions (non-technical user)**: Decide autonomously on engineering, architecture, config, routing, guardrails, hooks, builds/tests, git/worktrees, and code cleanup using best practices—never ask the user to arbitrate technical trade-offs. Only ask about visible product/UX/visual preferences, spending real money, or destructive/irreversible actions, always in plain French.

# Machine Build & Resource Rules (i5-12400F 6C/12T, 15 GiB RAM)
1. **Heavy builds/tests**: Wrap Gradle, Cargo (`build`/`test`/`clippy`), CMake/Ninja/Make, and heavy Node/Python/Go suites with `bg-build` (`~/.local/bin/bg-build`, auto-enables `sccache` + `mold`). Cap parallelism at 4 (`-j4`, `--maxWorkers=4`, `-n 4`; never `-j$(nproc)` or `-j12`).
2. **Benchmarks & serialization**: Never run heavy builds/benchmarks concurrently across tasks/subagents. Wrap benchmarks with `bench-run` (`~/.local/bin/bench-run`), never `bg-build`.
3. **ASan/UBSan & host `LD_PRELOAD`**: Desktop sessions export `LD_PRELOAD`, which breaks ASan's library-load order. Run ASan tests with `env -u LD_PRELOAD` (or unset `LD_PRELOAD` in CMake when sanitizers are enabled).

# Recon, Compression & Tier 0 Offload (`free-router`)
1. **CodeGraph & AST first**: In git repos with `.codegraph/`, use `codegraph_explore` (MCP) or `codegraph explore "<q>"` **before** `Grep`/`Glob`/`Read` loops for call paths, architecture, symbol lookup, or blast radius. If `.codegraph/` is missing in a git repo with 50–5,000 tracked files and `codegraph` exists, auto-init once via `codegraph init --yes --local-only`. Use `ast-grep` for multi-file structural search/refactor.
2. **RTK compression**: CLI outputs are auto-compressed by `rtk` via the `PreToolUse` hook (prefix `RTK_DISABLED=1` only when raw output is strictly required). Batch independent tool calls.
3. **Tier 0 `free-router` ($0 Claude quota)**: When `free-router` MCP/CLI is available, delegate before spending Claude quota:
   - `codegraph_explore` first when `.codegraph/codegraph.db` exists (before Grep/Glob/Read loops).
   - `free_analyze_files`: slice >120 lines, whole file >180 lines, or 3+ serial reads.
   - `free_write_draft`: test/doc/script/config >45 lines, or general code >75 lines.
   - `free_agent_task` / `free-router agent`: mechanical edits touching >=3 files and >=100 lines.
   - `free-router review --diff`: first-pass review of diffs >150 lines.
   Always verify Tier 0 output; fall back cleanly on error. Keep architecture, subtle debugging, surgical edits, and final `git diff` + test verification on Claude.
4. **Model & Budget Hierarchy (1-2 Claude Team Standard seats shared with Antigravity & Codex)**:
   - Tier 0: free-router ($0 Claude quota), see rule 3.
   - Haiku (`CLAUDE_CODE_SUBAGENT_MODEL=haiku`): default exploratory/recon subagents.
   - Sonnet (`model: "sonnet"`, `effortLevel: "medium"`): default primary work and coding/review subagents; pass `model: "sonnet"` explicitly on Agent/Task.
   - Opus (`opus` or `opusplan` + high effort): strictly reserved for complex architecture, deep root-cause debugging, and security/final audits.
5. **Cross-subscription delegation (T3 Code)**: In T3 Code, call `orchestrator_capabilities` once for the live active subscriptions/providers/models (never hardcode model names), then run `~/.local/bin/t3-quota` to see each subscription's real remaining quota/auth state before choosing a target, and delegate via `delegate_task` to a connected subscription with headroom—auto-pick the lightest/smallest suitable model for small/routine/recon/parallel tasks (prefer free / 0%-quota / non-premium, respect live quota/pacing, use heavy/premium only for complex work or when that subscription needs it); skip unauthenticated/nearly-exhausted providers and never invent a model ID not in the returned list.

# Project State, Modularity & Git
1. **`HANDOFF.md` & Compaction**: Read `<project>/HANDOFF.md` before scanning; update (< 40 lines: **Done**, **Current state**, **Uncertainties/Dead ends**, **Next**) at milestones and before `/compact`.
2. **Modularity**: Keep files cohesive (< ~800 lines / ~30 KB). Maintain concise project instructions (`CLAUDE.md`, < 40 lines) on new projects or layout/build/test changes.
3. **Atomic Git & Concurrent Session Safety**: On repos with `origin`, `git pull --ff-only` before editing if clean. Check `git status --porcelain` and `.git/index.lock` first; on unexpected uncommitted changes, isolate in a sibling worktree (`../<repo>-wt-<slug>`, new branch) without touching the main tree. Inspect `git status`/`git diff`; commit verified milestones cleanly (exclude build outputs, secrets, temp files, untracked `HANDOFF.md`) and auto-push (`git push`, never force-push unasked).

# Bugfix, Performance & AI-Config Verification
1. **Bugfixes (2-strike rule)**: Deterministic failing test → fix root cause → audit sibling bugs → verify with linters/sanitizers + full test suite. After 2 failed fix attempts on the same error, stop editing, re-read the full stacktrace and surrounding code, and state the root-cause hypothesis before touching code again.
2. **Performance**: `bench-run` cold & warm before/after on realistic inputs → cut real work (complexity, allocs, locks, I/O) before caching/concurrency → verify correctness + RAM/startup/CPU.
3. **AI-config verification**: Never read/expose local secrets (`.env`, `free-router.env`, `service.json`, `.credentials.json`, `auth.json`). Before committing/pushing `ai-config` changes, run `ai-config-verify` (exit 0) and `ai-config-sync --scan-only` (exit 0); log harness workarounds & prune triggers in `ai-config/HARNESS_DECISIONS.md`.
