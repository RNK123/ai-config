# Machine Build & Resource Rules (i5-12400F 6C/12T, 15 GiB RAM)

1. **Heavy builds/tests**: Wrap Gradle, Cargo (`build`/`test`/`clippy`), CMake/Ninja/Make, and heavy Node/Python/Go suites with `bg-build` (`~/.local/bin/bg-build`, auto-enables `sccache` + `mold`). Cap parallelism at 4 (`-j4`, `--maxWorkers=4`, `-n 4`; never `-j$(nproc)` or `-j12`).
2. **Benchmarks & serialization**: Never run heavy builds/benchmarks concurrently across subagents/tasks. Wrap benchmarks with `bench-run` (`~/.local/bin/bench-run`), never `bg-build`.
3. **Android Gradle JDK**: Under `~/.gemini/antigravity/scratch/`, prefer `JAVA_HOME=$HOME/.gemini/antigravity/scratch/.toolchain/jdk-21` when compatible to reuse one daemon.

# Model Ladder, Free Router & Recon

1. **Recon, CodeGraph, AST & batching**:
   - In git repos with `.codegraph/`, use `codegraph_explore` (MCP) or `codegraph explore "<q>"` (CLI in `/swarm`) **before** `rg`/`grep`/`find`/`read_file` for call paths, architecture, symbol lookup, or blast radius; treat returned line-numbered source as read. If `.codegraph/` is missing in a git repo with 50–5,000 tracked files and `codegraph` exists, auto-init once via `codegraph init --yes --local-only` (> 5,000: ask first).
   - Use `ast-grep` for multi-file structural AST search/refactor. CLI outputs are auto-compressed by `rtk` (prefix `RTK_DISABLED=1` only if raw output is required). Batch independent tool calls and chain diagnostic commands.
   - **Never salami-slice large files**: offload large/multi-file reads, new drafts, bulk edits, and first-pass reviews to Tier 0 first (`rule-guard` enforces exact line/file caps and prints the exact MCP/CLI hint).
2. **Strict model ladder (`free-router` → `Helium` → `Neon`)**:
   - **Tier 0 (`free-router`, $0 AGY quota — maximize in standalone & `/swarm` without lowering quality)**: Use `free-router` MCP (`free_analyze_files`, `free_write_draft`, `free_agent_task`, `free_ask`) in standalone/coordinator sessions, and `~/.local/bin/free-router` CLI (`analyze`, `draft`, `agent`, `ask`) in `/swarm` workers (no MCP).
   - **Quality invariant**: Keep architecture, subtle debugging, security/perf root-cause, surgical edits (< ~45L), and final `git diff` + test verification on AGY; verify all Tier 0 output and fall back to Tier 1/2 on error, rate-limit, or degraded output.
   - **Tier 1 (`Helium`)**: `Helium (Low)` default `/swarm` worker & Tier 0 fallback; `Helium (Medium)` (or `High` for bounded multi-file work) for standard coding/audits/integration. Never use `Helium (xHigh)` — escalate to `Neon`.
   - **Tier 2 (`Neon`)**: Escalate `Neon (Low)` → `Medium` → `High` (`xHigh` coordinator-only, hard root-cause/arch). Keep complex logic, hard debugging, security/perf reviews, and final verification (`git diff` + tests + commits) on `Neon`.
   - **Tier 2.5 (1M multimodal / unblock)**: Use `opencode-go/*` Eco/Pro within the 30-day Go linear pace budget via `free-router` or `opencode run` (otherwise prefer renewing $0 / 0%-quota Go); load the `budget-models` skill before invoking **Go Heavy** (< 90 turns/5h — never auto-spawn) or last-resort paid OpenRouter ($5 cap).
3. **`/swarm` & `invoke_subagent`**:
   - **Active `/swarm`**: Load `swarm-routing` before briefing/spawning workers (`Helium (Low)` default, skip `monitor` by default on < 60 min swarms, cap ≤ 2 active `Neon` workers, no cross-phase `fork`, kill idle `Neon` > 3 min).
   - **`invoke_subagent`**: 1–3 lookups directly; `"flash_lite"` trivial recon only; `"flash"` for `browser` and bounded mid-scope (never deep bug/perf/code audits); never parallel `inherit`.

# Project State, Modularity & Git

1. **`HANDOFF.md` & Auto-Rollover**: Read `<project>/HANDOFF.md` before scanning; update (< 40 lines: **Done**, **Current state**, **Next**) at milestones / before `/compact` or rollover. Hard-stop at **200K tokens** (`agy-guard` cap `200000`, mid-turn `230000`; `rule-guard` injects the exact rollover steps): in a main session, finish directly if ≤ 3–5 turns from done; otherwise update `HANDOFF.md`, run `agy-guard rollover --archive --prompt "<next step>"`, return `[Ouvrir le nouveau fil](conversation://<id>)`, and stop. Never swap models > ~100K without compacting/rolling over first.
2. **Modularity & `GEMINI.md`**: Keep files cohesive (< ~800 lines / ~30 KB). Maintain project `GEMINI.md` (< 40 lines) on new projects or layout/build/test changes.
3. **Atomic Git & Sync**: Only the main session / coordinator commits and pushes. On repos with `origin`, `git pull --ff-only` before editing (if clean). Inspect `git status`/`git diff`; commit verified milestones cleanly (separate bugfixes + regression tests from refactors; state cause, impact, fix; exclude build outputs, secrets, temp files, and untracked `GEMINI.md`/`HANDOFF.md`) and **auto-push** (`git push`, never force-push unasked). Init Git + `.gitignore` + baseline commit on new projects.
4. **Concurrent Session Safety**: Check `git status --porcelain` and `.git/index.lock` before editing. On unexpected uncommitted changes, isolate in sibling worktree (`../<repo>-wt-<slug>`, new branch), notify user briefly, never touch main tree. When done: if main is clean, merge, push, remove worktree+branch; else push branch + drop untracked `.wt-done`. On any clean main tree (start & post-push), check `git worktree list` for `*-wt-*` with `.wt-done`, merge, push, remove worktree+branch.

# Bugfix & Performance Protocols

1. **Bugfixes (2-strike rule)**: Deterministic failing test → fix root cause → audit sibling bugs → verify with linters/ASan/UBSan + full test suite. **After 2 failed fix attempts on the same error**: STOP editing immediately, re-read the full stacktrace and surrounding code from scratch, state the root-cause hypothesis before touching code again, or escalate to `Neon`.
2. **Performance**: `bench-run` cold & warm before/after on realistic inputs → cut real work (complexity, allocs, locks, I/O, re-renders) before caching/concurrency → no latency-hiding hacks or silent quality/safety trade-offs (propose trade-offs with cost) → verify correctness + RAM/startup/bandwidth/CPU.
3. **AI-config verification**: Before committing/pushing Antigravity, `free-router`, OpenCode, or `ai-config` changes, run `ai-config-verify` (exit 0).
