# ai-config — Project Guide (Claude Code)

Sanitized, secret-free mirror of local AI coding configs (Antigravity, Claude Code CLI+GUI, Codex CLI+GUI, T3 Code, `free-router`, OpenCode, `dsh`, resource wrappers) with zero-leak scanning and secret-preserving restore.

## Layout
- `scripts/export-sync.py` — export live configs → sanitize → scan against live secrets + regexes + `$HOME` → commit & push.
- `scripts/apply-config.py` — idempotent local installer/updater; atomic `0600`-safe writes, installs `bin/` and `systemd/` units without overwriting existing local secrets or malformed JSON/TOML.
- `antigravity/`, `claude-code/`, `codex/`, `t3-code/`, `shared/`, `rtk/`, `git-hooks/`, `free-router/`, `opencode/`, `dsh/`, `bin/`, `systemd/` — exported sanitized configs & templates.
- `scripts/verify-stack.py`, `bin/ai-config-verify` — full stack verification (`ai-config-verify`).

## Commands
- Dry-run export + leak scan: `ai-config-sync --dry-run`
- Leak scan only: `ai-config-sync --scan-only`
- Sync & commit locally: `ai-config-sync --no-push`
- Sync, commit & push: `ai-config-sync`
- Dry-run apply: `python3 scripts/apply-config.py --dry-run`
- Targeted apply: `python3 scripts/apply-config.py --only claude-code,codex`
- Verify stack: `ai-config-verify` · Live ping: `ai-config-verify --live-ping`

## Security Rules
- NEVER commit `*.env`, `service.json`, `.credentials.json`, `auth.json`, runtime `*.json` caches, or hardcoded `/home/<user>` paths.
- Always run `ai-config-sync --scan-only` (exit 0) before any manual commit or push.
- Always run `ai-config-verify` (exit 0) before committing or pushing config changes.
