# Machine Build & Resource Rules (i5-12400F 6C/12T, 15 GiB RAM)

1. **Heavy builds/tests**: Wrap Gradle, Cargo (`build`/`test`/`clippy`), CMake/Ninja/Make, and heavy Node/Python/Go suites with `bg-build` (`~/.local/bin/bg-build`, auto-enables `sccache` + `mold`). Cap parallelism at 4 (`-j4`, `--max-workers=4`; never `-j$(nproc)` or `-j12`).
2. **Benchmarks & serialization**: Never run heavy builds/benchmarks concurrently across subagents/tasks. Wrap benchmarks with `bench-run` (`~/.local/bin/bench-run`), never `bg-build`.
3. **Android Gradle JDK**: Under `~/.gemini/antigravity/scratch/`, prefer `JAVA_HOME=$HOME/.gemini/antigravity/scratch/.toolchain/jdk-21` when compatible to reuse one daemon.

# Model Ladder, Free Router & Swarm Routing

1. **Recon, CodeGraph, AST & batching**:
   - In git repos with `.codegraph/`, call `codegraph_explore` (MCP, or `codegraph explore "<query>"` CLI in `/swarm`) **before** `grep`/`find`/`read_file` for call paths, architecture, symbol lookup, or blast radius; treat returned line-numbered source as read. If `.codegraph/` is missing in a git repo with **50–5,000 tracked files** (`git ls-files | wc -l`) and `codegraph` exists, auto-init once via `codegraph init --yes --local-only` (> 5,000: ask first).
   - Use `ast-grep` for multi-file structural AST search/refactor instead of `rg` + N× `read_file`/`edit_file`. CLI outputs are auto-compressed by `rtk` hook (prefix `RTK_DISABLED=1` only if raw output is required).
   - Otherwise on repos > ~15 files / > ~150 KB, map with `find`/`wc -l`/`rg` first; slice files > ~200 lines (`StartLine..EndLine`, always load target functions + direct interfaces before editing). Batch independent tool calls in one turn and chain diagnostic commands in one `run_command`.
2. **Strict model ladder (`free-router` → `Helium` → `Neon`)**:
   - **Tier 0 (`free-router`, \$0 AGY quota, mandatory triggers)**: Standalone/coordinator uses `call_mcp_tool(ServerName="free-router", ...)` (no schema read); **`/swarm` workers** (no MCP) use `~/.local/bin/free-router` via `run_command` (`analyze`, `draft`, `agent`, `ask`, supports `-i` or stdin):
     - `free_analyze_files({paths, instruction})` / `free-router analyze`: **MUST use** instead of `read_file` to map/triage logs or files > 300 lines, or ≥ 2 files > 200 lines when verbatim lines aren't needed.
     - `free_write_draft({output_path, instruction, context_paths?})` / `free-router draft`: **MUST use** instead of `write_file` for standalone/loosely-coupled new files > ~60 lines (tests, docs, scripts, fixtures, boilerplate; pass context paths for existing types/interfaces).
     - `free_agent_task({workspace_dir, task, timeout_seconds?})` / `free-router agent`: **MUST use** for closed-spec mechanical edits (≥ 3 files and > ~150 diff lines; never subtle concurrency/arch or parallel with heavy builds/benchmarks; review `git diff` + verify before commit).
     - `free_ask({prompt, system?})` / `free-router ask`: long-form drafting / second opinions (skip short Q&A).
     - Skip for < ~60-line edits, tightly coupled core logic, exact symbol edits, or subtle debug/security/arch; verify output and fall back to Tier 1/2 on error/rate-limit/degraded output.
   - **Tier 1 (`Helium`)**: `Helium (Low)` default `/swarm` worker & Tier 0 fallback; `Helium (Medium)` (or `High` for bounded multi-file work) for standard coding/audits/integration. Avoid `Helium (xHigh)` — escalate to `Neon`.
   - **Tier 2 (`Neon`)**: Escalate `Neon (Low)` → `Medium` → `High` (`xHigh` only for hard root-cause/arch). Keep complex logic, hard debugging, security/perf reviews, and final verification (`git diff` + tests + commits) on `Neon`.
   - **Tier 2.5 (1M multimodal / unblock)**: `opencode run -m opencode-go/...` first, then paid `openrouter/meta/muse-glimmer-1.5` last resort (see **§5**).
3. **`/swarm` policy** *(auto when `/swarm` active; `swarm(action="models", all=true)` for IDs)*:
   - **Coordinator**: `Neon (High)` (never `Carbon`/`Opus`; switch self from `xHigh` via `swarm(action="model")`). Tight briefs reminding workers to use `free-router` CLI via `run_command`; no empty board-polls; kill finished `Neon` workers promptly (avoid > 3 min `swarm_wait` 100K+ cache-miss spikes); review diffs; kill all workers incl. `monitor` when done.
   - **Monitor**: skip < ~15 min swarms; else pin to `Helium (Low)`.
   - **No cross-phase `fork`**: spawn fresh workers from concise briefs (avoids 150K+ cache-miss spikes).
   - **Workers**: `Helium (Low)` *(default)* for `monitor`, `bench`, recon, logs, docs, `HANDOFF.md`, dedicated test/boilerplate/lint workers (paired with `free-router draft`; don't bundle 400-line tests in `Neon` workers); `Helium (Medium/High)` for standard features/bugfixes, Phase 1 audits (`free-router analyze` first), `integrator`; `Neon (Low/Medium)` *(≤ 2/swarm)* for complex logic, subtle debug, `verifier`/security-perf; `Neon (High/xHigh)` coordinator or ≤ 1 deep worker (never parallel heavy, never `xHigh` idling).
4. **`invoke_subagent`**: 1–3 file lookups directly. `"flash_lite"` (`gemini-3.5-flash-lite`) trivial recon only; `"flash"` for `browser` and bounded mid-scope (never deep bug/perf/code audits — do directly, 1 `inherit`, or `/swarm` `Neon`). Never parallel `inherit`.
5. **Budget & rate limits**:
   - **OpenCode Go (`opencode-go/*`)**: $10/mo flat, shared quota (**20%/5h**, **50%/wk**). Best value: `deepseek-v4.1-flash` (1M Vision, $0.15/$0.60, $0.003 cacheR, *peak ×2* Mon–Fri 01–04 & 06–10 UTC), `muse-ember-1.1` (1M PDF/img/vid, $0.07/$0.002 cacheR), `mimo-v2.6-flash` (1M omni, $0.14/$0.0028 cacheR), `mimo-v2.6-pro` (1M omni, $0.435/$0.0036 cacheR). **Never** auto-spawn heavy Go models (`gemini-4-argon`, `kimi-k3*`, `grok-4.7`, `qwen3.8-max`, `*-fast`) unasked. `free-router` cap: `DEEPSEEK_OPENCODE_GO_RPD=80` (Eco/Pro allowlist).
   - **Infron AI**: `:free` only ($0), **1,000 RPD total** shared (`DEEPSEEK_INFRON_PRIMARY_RPD=700`).
   - **OpenRouter**: **1,000 RPD / 20 RPM** shared `:free` (failures count); key capped at **$5**. Last-resort paid only if Go + `free-router` + `Helium`/`Neon` fail: `openrouter/meta/muse-glimmer-1.5` (1M text+img+vid, $0.30/$1.20, $0.04 cacheR; max **1–2 calls**, never in `/swarm` loop; `DEEPSEEK_OPENROUTER_PAID_RPD=25`).

# Project State, Modularity & Git

1. **`HANDOFF.md` & Compaction**: Read `<project>/HANDOFF.md` before scanning; update (< 40 lines: **Done**, **Current state**, **Next**) at milestones / before `/compact`. Hard-stop at **150K–160K tokens** (`agy-guard` cap `160000`, mid-turn `260000`; never drift > 200K — write `HANDOFF.md` + pause for `/compact` or `agy-guard rollover`) or > 20 min idle; **never swap models > ~100K** without compacting/resetting first.
2. **Modularity & `GEMINI.md`**: Keep files cohesive (< ~800 lines / ~30 KB). Maintain project `GEMINI.md` (< 40 lines) on new projects or layout/build/test changes.
3. **Atomic Git & Sync**: On repos with `origin`, `git pull --ff-only` before editing (if clean). Inspect `git status`/`git diff`; commit verified milestones cleanly (separate bugfixes + regression tests from refactors; state cause, impact, fix; exclude build outputs/secrets/temp/`GEMINI.md`/`HANDOFF.md`) and **auto-push** (`git push`, never force-push unasked). Init Git + `.gitignore` + baseline commit on new projects.
4. **Concurrent Session Safety**: Check `git status --porcelain` and `.git/index.lock` before editing. On unexpected uncommitted changes, isolate in sibling worktree (`../<repo>-wt-<slug>`, new branch), notify user briefly, never touch main tree. When done: if main is clean, merge, push, remove worktree+branch; else push branch + drop untracked `.wt-done`. On any clean main tree (start & post-push), check `git worktree list` for `*-wt-*` with `.wt-done`, merge, push, remove worktree+branch.

# Bugfix & Performance Protocols

1. **Bugfixes**: Deterministic failing test → fix root cause → audit sibling bugs → verify with linters/ASan/UBSan + full test suite.
2. **Performance**: `bench-run` cold & warm before/after on realistic inputs → cut real work (complexity, allocs, locks, I/O, re-renders) before caching/concurrency → no latency-hiding hacks or silent quality/safety trade-offs (propose trade-offs with cost) → verify correctness + RAM/startup/bandwidth/CPU.
