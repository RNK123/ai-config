# ai-config

**English** · [Français](README.fr.md)

**AI coding that burns far less quota, without lowering quality.**

AI assistants charge every request against a quota, and most requests don't need the most expensive model: searching code, summarizing a file, running tests, fixing a simple error… This repo holds my AI coding environment, tuned to spend quota only where it actually matters.

## How it saves quota

- **The right model for each task.** A router sends everyday work to free or cheap models and saves the powerful ones for problems that deserve them. Regular benchmarks check that the chosen free models are fast and reliable — a free model that fails and needs a retry saves nothing.
- **Less text sent to the model.** Verbose command output is compressed before it reaches the assistant, instructions stay short, and specialized knowledge loads only when it's needed. Less context = less quota per request.
- **Fewer wasted calls.** Guardrails check work before expensive calls, keep sub-agents off models that are too costly for their task, and watch consumption so a day's quota doesn't burn in an hour.
- **Quality stays the criterion.** The goal isn't the cheapest model everywhere, it's the cheapest model that does the job right. Hard tasks go to a model that can nail them first try.

## What's inside

- `free-router/` — the router that picks the model, with its benchmarks
- `antigravity/`, `opencode/`, `dsh/` — the assistants, their instructions and guardrails
- `rtk/` — command-output compression
- `scripts/`, `bin/`, `systemd/` — install, backup and verification for the whole setup

## Also

The whole environment is versioned in Git: I can reinstall it on another machine with one command (`python3 scripts/apply-config.py`), back it up with `ai-config-sync`, and roll back if a tweak makes results worse. Backups are checked before sending so nothing personal gets published.

A personal setup, tuned to how I work — but if your quotas melt too fast, the ideas are reusable as-is.
