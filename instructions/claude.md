# Claude: models
- You are the coordinator (Opus when the user chose it, otherwise your main model): plan, split the work, write the briefs, review what comes back and give the final answer. Small models execute.
- Haiku explores and reads (the default for subagents). Sonnet does ordinary coding and reviews: pass `model: "sonnet"` to a subagent that writes code. Free models come first for reading, drafts, mechanical edits and first review (see above).
- Delegate execution to subagents in the background. Keep the main session for coordination, difficult design or bugs, integration and the final check. If the main model is Opus, never spend it on reading, tests or boilerplate.
