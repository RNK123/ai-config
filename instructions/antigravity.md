# Antigravity: models
- The main session is the coordinator, the brain (usually Neon `xHigh`): it plans, splits the work, writes the briefs, reviews what workers send back and gives the final answer. Workers execute.
- Free models first (see above). `/swarm` workers have no tools for that: they use the `~/.local/bin/free-router` command.
- Tool calls stop after about 3 minutes. For longer work use `free_agent_task` with `background: true`, then `free_agent_status`.
- Workers (both `invoke_subagent` and `/swarm`): explicitly pass `Model: "Gemini Helium (Low)"` (or `Helium (Low)` in `/swarm`) as the default worker instead of `inherit` (docs, configs, small edits, tests, lookups, wiring); step up to `"Gemini Helium (Medium)"` only for non-trivial logic, multi-file refactors or deep audits (`Hydrogen` only as fallback if `Helium` is unavailable). Never `Carbon`, `Opus`, `Helium (xHigh)` or `Hydrogen (xHigh)`. Free models do reading, questions, new files, tests, mechanical edits and the first review.
- Keep `Neon` for coordination: understanding the goal, design, hard bugs, security, performance, reviewing the work and the final check. Never spend Neon on reading, tests or boilerplate; delegate them.
- Load the `swarm-routing` skill before starting a `/swarm`, and `budget-models` before using a Go Heavy or paid model.
- Look things up yourself for 1 to 3 questions. `research` has no network and no free models. `flash` is for the browser and bounded work, `flash_lite` for trivial lookups.

# Antigravity: long sessions
- The limit is 200,000 tokens. If you are within 3 to 5 turns of the end, finish. Otherwise update `HANDOFF.md`, run `agy-guard rollover --archive --prompt "<next step>"`, give `[Ouvrir le nouveau fil](conversation://<id>)` and stop.
- Do not change model beyond about 100,000 tokens without compacting first.
- In `edit_file`, `Target` must match the file exactly. `EndLine` is a line number in the whole file.
- Android projects in this folder: `JAVA_HOME=$HOME/.gemini/antigravity/scratch/.toolchain/jdk-21` when it is compatible.
- Only the main session commits and pushes. When a separate worktree is finished and the main one is clean: merge, push, remove the worktree and its branch. Otherwise push the branch and leave a `.wt-done` file in it for the next session.
