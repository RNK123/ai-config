<p align="center">
  <img src="assets/logo.svg" alt="ai-config logo" width="112" height="112">
</p>

<h1 align="center">ai-config</h1>

<p align="center">
  <strong>English</strong> · <a href="README.fr.md">Français</a>
</p>

**AI coding that burns far less quota, without lowering quality.**

AI assistants charge every request against a quota, and most requests don't need the most expensive model: searching code, summarizing a file, running tests, fixing a simple error… This repo holds my AI coding environment, tuned to spend quota only where it actually matters.

## How it saves quota

- **The right model for each task.** A router sends everyday work to free or cheap models and saves the powerful ones for problems that deserve them. Regular benchmarks check that the chosen free models are fast and reliable — a free model that fails and needs a retry saves nothing.
- **Less text sent to the model.** Verbose command output is compressed before it reaches the assistant, instructions stay short, and specialized knowledge loads only when it's needed. Less context = less quota per request.
- **Fewer wasted calls.** Guardrails check work before expensive calls, keep sub-agents off models that are too costly for their task, and watch consumption so a day's quota doesn't burn in an hour.
- **Quality stays the criterion.** The goal isn't the cheapest model everywhere, it's the cheapest model that does the job right. Hard tasks go to a model that can nail them first try.

## How it works once installed

1. **You install** with `python3 scripts/apply-config.py` (or target a single assistant with `--only claude-code`, `--only codex`, or `--only grok-build`; both CLI and Desktop GUI are configured automatically). The script first looks at the configurations already on your machine: if API access or preferences are already set up there, it reuses and preserves them as-is, without overwriting them. On Codex, approve the installed hooks once with `/hooks` on first launch.
2. **You add your own if you want.** If some access is missing, the install summary says which. You can then add your own keys, including for free providers — you choose which ones to plug in.
3. **The assistants delegate.** Once running, tasks that don't need the main model are spread across several free providers and their free models, depending on who's available and reliable at the time. The main model keeps steering and handling the hard problems, while everyday work happens elsewhere, without burning its quota.

## What's inside

- `free-router/` — the router that picks the model, with its benchmarks
- `antigravity/`, `claude-code/`, `codex/`, `t3-code/`, `opencode/`, `dsh/`, `grok-build/` — the assistants (CLI & GUI), their instructions and guardrails
- `shared/hooks-lib/` — shared guard core for Claude Code and Codex hooks
- `rtk/` — command-output compression
- `scripts/`, `bin/`, `systemd/` — install, backup and verification for the whole setup

## Also

The whole environment is versioned in Git: I can reinstall it on another machine with one command (`python3 scripts/apply-config.py`), back it up with `ai-config-sync`, and roll back if a tweak makes results worse. Backups are checked before sending so nothing personal gets published.

A personal setup, tuned to how I work — but if your quotas melt too fast, the ideas are reusable as-is.
