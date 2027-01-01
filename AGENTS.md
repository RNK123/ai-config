# ai-config

Settings, instructions and guards of my AI coding assistants, and a small router that sends routine work to free models. Goal: far less quota, same quality.

## How it works

- The repository is the source. `ai-config.toml` lists every installed file, from where to where; nothing else is installed.
- `ai-config apply` remembers what it installed (`~/.local/state/ai-config/`), so it can tell which side changed. A file changed on both sides is a conflict and is left alone.
- To change something: edit it here, `ai-config check --repo`, commit, `ai-config apply`. Never edit an installed copy.
- The daily timer runs `ai-config sync`: settings changed on the machine come back here, are committed and pushed. It never installs.
- `how = "merge"` entries own only the keys present in their source file; the rest of the target belongs to the user.

## Layout

| Folder | Content |
|---|---|
| `instructions/` | `common.md` for every assistant, then one short file each |
| `router/` | `engine.py` (models), `agent.py` (multi-file edits), `tools.py`, `server.py`, `cli.py`; policy in `router.toml` |
| `guards/` | `lib/` shared by Claude Code, Codex and Cursor; `antigravity/`; `git/` |
| `opencode-plugins/` | `subagent-model-guard/routes.json` lists the models OpenCode may use |
| `settings/`, `skills/`, `dashboard/` | settings and extensions of each assistant |
| `installer/`, `bin/`, `systemd/`, `devtools.toml` | the `ai-config` command, small programs, timers, pinned tools |
| `tests/` | never touch the real home, network or services |

## Commands

`ai-config` (what differs) · `diff` · `apply` · `adopt` · `undo` · `sync` · `check [--repo] [--quick]` · `scan` · `tools`

## Rules

- Never commit `*.env`, `service.json`, `.credentials.json`, `auth.json`, caches, or a `/home/<user>` path. Run `ai-config scan` before a manual commit; the push hook runs `check --repo`.
- A model enters `router.toml` only if it is free and proven on real calls. An unlisted model cannot be called, which is what keeps the router from spending money.
- A guard either protects (secrets, destructive commands, guards themselves) or reminds once. Do not add a rule that blocks for economy: measured, those cost more than they saved.
- A new rule needs an observed failure, written in `HARNESS_DECISIONS.md` with the condition for removing it.
- Standard library only. Prefer deleting code to adding an option.
