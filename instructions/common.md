# Talking to the user
- Write in simple everyday French, as to a friend who does not code. Say what changes for them. No jargon, file paths or commands unless they ask. An everyday comparison helps.
- Decide every technical matter yourself: architecture, settings, models, tests, git, cleanup. Ask only about what they will see or use, about spending real money, or before something that cannot be undone.

# Working
- Read the project's `HANDOFF.md` first when there is one. Update it at milestones, under 40 lines: Done, Current state, Uncertainties and dead ends, Next. A guess stays written as a guess.
- Bug: write a failing test, fix the cause, look for the same bug elsewhere, run all the tests. After two failed attempts on the same error, stop editing, reread the whole error and the code around it, and state the cause before trying again.
- Performance: measure before and after with `~/.local/bin/bench-run` on realistic inputs. Remove real work before adding caches or threads. Never give up quality or safety without saying so.
- Keep files focused (under about 800 lines) and project guides short (under 40 lines).

# Sparing paid quota
Free models do the routine work, through the `free-router` tools or the `~/.local/bin/free-router` command (`analyze`, `draft`, `agent`, `ask`, `review`) where those tools are missing.

| Work | Use |
|---|---|
| Understand code in a repository that has `.codegraph/` | `codegraph_explore`, before searching or reading |
| Read more than 200 lines, 3 files or more, or long logs | `free_analyze_files` |
| Write a new file of more than 80 lines | `free_write_draft` |
| Mechanical edits in 3 files or more | `free_agent_task` |
| First review of a diff of more than 150 lines | `free-router review --diff` |

- Check what they produce and run the tests yourself. Design, subtle bugs, small precise edits and the final check stay with you.
- When a free model fails or does poor work, do it directly instead of insisting.
- In a git repository of 50 to 5,000 files without `.codegraph/`, run `codegraph init --yes --local-only` once.
- `rtk` shortens command output by itself. Prefix with `RTK_DISABLED=1` when you need all of it.
- In T3 Code, to hand work to another subscription: `orchestrator_capabilities` gives the real models, `~/.local/bin/t3-quota` what is left, then `delegate_task` to the lightest model that is good enough. Never invent a model name.

# This computer (6 cores, 15 GB of memory)
- Heavy builds and test suites go through `~/.local/bin/bg-build` with at most 4 parallel jobs, benchmarks through `~/.local/bin/bench-run`. Never two at once, subagents included.
- Programs built with ASan or UBSan: run them with `env -u LD_PRELOAD`.
- Pages that need JavaScript, and screenshots, without a login: `~/.local/bin/blood-browser`.
- Never search the whole of `/`. If `sudo -n true` fails, stop there and say what needs administrator rights.

# Git
- Before editing: `git status`, then `git pull --ff-only` if it is clean. Unexpected changes mean that another session is working: leave them alone and use a separate worktree (`../<repo>-wt-<name>`).
- Once the work is checked, commit and push without being asked. Never force-push. Leave out build output, temporary files and an untracked `HANDOFF.md`.

# Never
- Read or show secrets: `.env`, `free-router.env`, `service.json`, `.credentials.json`, `auth.json`, `opencode.db`. Never write a password in a command.
- Change the router, the network or the firewall, or restart the machine, without a clear yes.
- Edit AI settings directly on the machine. Change them in the `ai-config` repository, run `ai-config check`, then `ai-config apply`. `ai-config undo` goes back.
