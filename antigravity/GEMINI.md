# Machine Build & Resource Rules (i5-12400F 6C/12T, 15 GiB RAM)

1. **Heavy builds/tests**: Wrap Gradle, Cargo (`build`/`test`/`clippy`), CMake/Ninja/Make, and heavy Node/Python/Go suites with `bg-build` (`~/.local/bin/bg-build`, auto-enables `sccache` + `mold`). Cap parallelism at 4 (`-j4`, `--max-workers=4`; never `-j$(nproc)` or `-j12`).
2. **Benchmarks & serialization**: Never run heavy builds/benchmarks concurrently across subagents/tasks. Wrap benchmarks with `bench-run` (`~/.local/bin/bench-run`), never `bg-build`.
3. **Android Gradle JDK**: Under `~/.gemini/antigravity/scratch/`, prefer `JAVA_HOME=$HOME/.gemini/antigravity/scratch/.toolchain/jdk-21` when compatible to reuse one daemon.

# Model Ladder, Free Router & Recon

1. **Recon, CodeGraph, AST & batching**:
   - In git repos with `.codegraph/`, call `call_mcp_tool(ServerName="codegraph", ToolName="codegraph_explore", Arguments={"query": "<symbols or question>", "projectPath": "<repo_root>"})` (or `codegraph explore "<query>"` CLI in `/swarm`) **before** `rg`/`grep`/`find`/`read_file` for call paths, architecture, symbol lookup, or blast radius; treat returned line-numbered source as read. If `.codegraph/` is missing in a git repo with **50–5,000 tracked files** (`git ls-files | wc -l`) and `codegraph` exists, auto-init once via `codegraph init --yes --local-only` (> 5,000: ask first).
   - Use `ast-grep` for multi-file structural AST search/refactor instead of `rg` + N× `read_file`/`edit_file`. CLI outputs are auto-compressed by `rtk` hook (prefix `RTK_DISABLED=1` only if raw output is required).
   - **Never salami-slice large files**: for any file > 250 lines or ≥ 2 files > 200 lines, call `free_analyze_files` FIRST to get exact line numbers, then `read_file` only the narrow target slice (≤ 150L) needed for `edit_file` (`rule-guard` enforces per-file cumulative & multi-file read caps). Batch independent tool calls in one turn and chain diagnostic commands in one `run_command`.
2. **Strict model ladder (`free-router` → `Helium` → `Neon`)**:
   - **Tier 0 (`free-router`, \$0 AGY quota, mandatory — auto-enforced by `rule-guard`, no schema read needed)**: Standalone/coordinator calls `call_mcp_tool(ServerName="free-router", ToolName=..., Arguments=...)`; **`/swarm` workers** (no MCP) use `~/.local/bin/free-router` via `run_command`:
     - `ToolName="free_analyze_files"`, `Arguments={"paths": ["<abs_path>", ...], "instruction": "<question with line numbers>"}` (CLI: `free-router analyze -i "<q>" <files...>`): **MUST use** instead of `read_file` to map/triage logs or files > 250 lines, or ≥ 2 files > 200 lines.
     - `ToolName="free_write_draft"`, `Arguments={"output_path": "<abs_path>", "instruction": "<spec>", "context_paths": [...]}` (CLI: `free-router draft -o <out> -i "<spec>" -c <refs...>`): **MUST use** instead of `write_file` for standalone/loosely-coupled new files > 60 lines (required first for any new file > 180 lines).
     - `ToolName="free_agent_task"`, `Arguments={"workspace_dir": "<abs_dir>", "task": "<spec>"}` (CLI: `free-router agent`): **MUST use** for closed-spec mechanical edits (≥ 3 files and > ~150 diff lines; never subtle concurrency/arch or parallel with heavy builds/benchmarks; review `git diff` + verify before commit).
     - `ToolName="free_ask"`, `Arguments={"prompt": "<prompt>"}` (CLI: `free-router ask`): long-form drafting / second opinions (skip short Q&A).
     - Skip for < ~60-line edits, tightly coupled core logic, exact symbol edits, or subtle debug/security/arch; verify output and fall back to Tier 1/2 on error/rate-limit/degraded output.
   - **Tier 1 (`Helium`)**: `Helium (Low)` default `/swarm` worker & Tier 0 fallback; `Helium (Medium)` (or `High` for bounded multi-file work) for standard coding/audits/integration. Avoid `Helium (xHigh)` — escalate to `Neon`.
   - **Tier 2 (`Neon`)**: Escalate `Neon (Low)` → `Medium` → `High` (`xHigh` only for hard root-cause/arch). Keep complex logic, hard debugging, security/perf reviews, and final verification (`git diff` + tests + commits) on `Neon`.
   - **Tier 2.5 (1M multimodal / unblock)**: `opencode-go/*` Eco/Pro models (flat \$10/mo, generous per-model allowances) may be used freely via `free-router` or `opencode run`; load the `budget-models` skill before invoking **Go Heavy** (< 90 turns/5h — `never` auto-spawn) or last-resort paid OpenRouter (\$5 cap).
3. **`/swarm` & `invoke_subagent`**:
   - **Active `/swarm`**: Load the `swarm-routing` skill before briefing/spawning workers (`Neon (High)` coordinator, `Helium (Low)` default workers, no cross-phase `fork`, kill idle `Neon` > 3 min).
   - **`invoke_subagent`**: 1–3 lookups directly; `"flash_lite"` trivial recon only; `"flash"` for `browser` and bounded mid-scope (never deep bug/perf/code audits); never parallel `inherit`.

# Project State, Modularity & Git

1. **`HANDOFF.md` & Auto-Rollover**: Read `<project>/HANDOFF.md` before scanning; update (< 40 lines: **Done**, **Current state**, **Next**) at milestones / before `/compact` or rollover. Hard-stop at **200K tokens** (`agy-guard` cap `200000`, mid-turn `230000`): in a **main session** (never `/swarm` workers/subagents), if the task is done or ≤ 3–5 turns from done, finish and reply directly (never spawn an empty rollover thread just to wait); only if substantial work remains, update `HANDOFF.md`, run `agy-guard rollover --archive --prompt "<next step>"`, return `[Ouvrir le nouveau fil](conversation://<id>)`, and stop (fallback: ask user to run `/compact`). Same at > 45 min idle (> 90K); **never swap models > ~100K** without compacting/rolling over first.
2. **Modularity & `GEMINI.md`**: Keep files cohesive (< ~800 lines / ~30 KB). Maintain project `GEMINI.md` (< 40 lines) on new projects or layout/build/test changes.
3. **Atomic Git & Sync**: On repos with `origin`, `git pull --ff-only` before editing (if clean). Inspect `git status`/`git diff`; commit verified milestones cleanly (separate bugfixes + regression tests from refactors; state cause, impact, fix; exclude build outputs/secrets/temp/`GEMINI.md`/`HANDOFF.md`) and **auto-push** (`git push`, never force-push unasked). Init Git + `.gitignore` + baseline commit on new projects.
4. **Concurrent Session Safety**: Check `git status --porcelain` and `.git/index.lock` before editing. On unexpected uncommitted changes, isolate in sibling worktree (`../<repo>-wt-<slug>`, new branch), notify user briefly, never touch main tree. When done: if main is clean, merge, push, remove worktree+branch; else push branch + drop untracked `.wt-done`. On any clean main tree (start & post-push), check `git worktree list` for `*-wt-*` with `.wt-done`, merge, push, remove worktree+branch.

# Bugfix & Performance Protocols

1. **Bugfixes**: Deterministic failing test → fix root cause → audit sibling bugs → verify with linters/ASan/UBSan + full test suite.
2. **Performance**: `bench-run` cold & warm before/after on realistic inputs → cut real work (complexity, allocs, locks, I/O, re-renders) before caching/concurrency → no latency-hiding hacks or silent quality/safety trade-offs (propose trade-offs with cost) → verify correctness + RAM/startup/bandwidth/CPU.
