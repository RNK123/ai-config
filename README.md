<p align="center">
  <img src="assets/logo.svg" alt="ai-config logo" width="112" height="112">
</p>

<h1 align="center">ai-config</h1>

<p align="center">
  <strong>English</strong> · <a href="README.fr.md">Français</a>
</p>

**Code with AI on far less quota, without lowering quality.**

AI assistants charge every request against a quota, and most requests don't need the most expensive model: searching code, summarizing a file, running tests, fixing a simple error… This repo holds my AI coding environment, tuned to spend quota only where it actually matters.

## How it saves quota

- **The right model for each task.** A small router sends everyday work to a few free models; the main model stays the coordinator: it plans, splits the work, delegates execution and checks what comes back. The list is short and chosen by hand: a model enters it only if it is free and has proven itself on real requests. When one fails, the next one answers.
- **Less text sent to the model.** Command output is compressed before it reaches the assistant, instructions fit on one page, and specialized knowledge loads only when it's needed.
- **A reminder, not a wall.** When an assistant is about to do a big routine job itself, a guard mentions the free option once, then lets it choose. Blocking more often cost more quota than it saved.
- **Quality stays the criterion.** The goal isn't the cheapest model everywhere, it's the cheapest model that does the job right. The main model checks what the others produce.

The same guards also protect the machine: they refuse reading key files, destructive commands, and any quiet edit of the guards themselves.

## Install

You need Git, Python 3.11 or later, Node, and the assistants you use.

```sh
git clone https://github.com/RNK123/ai-config.git && cd ai-config
python3 installer/ai_config.py apply
```

- **Nothing is overwritten silently.** A file that already exists and differs is reported and left alone. `ai-config diff` shows the difference, `ai-config apply --force` takes the repository's version. Your keys and your other preferences stay in place.
- **Everything can be undone.** `ai-config undo` puts the machine back as it was before the last install.
- **Keys stay with you.** `free-router status` tells which free services still need one.
- On Codex, approve the guards once with `/hooks`.

## Day to day

| Command | What it does |
|---|---|
| `ai-config` | Tells what differs between the repository and the machine |
| `ai-config apply` | Installs what changed in the repository |
| `ai-config sync` | Takes settings changed on the machine, commits and pushes them (runs by itself every day) |
| `ai-config undo` | Reverts the last install |
| `ai-config check` | Checks everything: secrets, files, tests, services |
| `ai-config tools` | Updates the small programs (runs by itself every week) |
| `free-router status` | Shows what the free models are doing |

The repository is searched for keys and personal data before every push.

## What's inside

- `ai-config.toml` — the list of everything that is installed, and where
- `instructions/` — one common part, then a few lines per assistant
- `router/` — the router; `router/router.toml` holds its whole policy
- `guards/` — the guards
- `settings/`, `skills/`, `opencode-plugins/`, `dashboard/` — settings and extensions of the assistants
- `bin/`, `systemd/`, `installer/` — commands, scheduled jobs and the installer

Assistants covered: Antigravity, Claude Code, Codex, Grok Build (Cursor), OpenCode, T3 Code and dsh.

A personal setup, tuned to how I work — but if your quotas melt too fast, the ideas are reusable as-is.
