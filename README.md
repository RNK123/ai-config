# ai-config

Sanitized, secret-free snapshot of a multi-tool AI coding stack: Antigravity, a Tier 0 `$0` free-router MCP/CLI, OpenCode, DeepSeek Harness (dsh), plus resource/benchmark wrappers and sync tooling.

Nothing here contains live credentials. Config files are exported as templates and rehydrated on each machine by `scripts/apply-config.py`, which preserves your local secrets.

## Layout

```
antigravity/
  GEMINI.md                    Global agent rules
  agy-guard.json               Quota-guard configuration
  mcp_config.free-router.json  MCP server entries (free-router + codegraph)
  plugins.json                 Reference manifest of public plugin remotes

free-router/
  src/*.py                     Router implementation modules
  bin/free-router              CLI entrypoint
  free-router.env.template     Env template (all secrets as __YOUR_*__)
  systemd/                     Auto-sync + twice-weekly live benchmark units

opencode/
  opencode.json.template       Multi-provider catalog + specialist agents
  AGENTS.md                    Agent instructions
  plugins/                     delegation-guard, desktop-notify,
                               refusal-fallback, subagent-model-guard

dsh/
  cordis.patch.yml.template    DeepSeek Harness profile patch

bin/
  bg-build                     Background build wrapper
  bench-run                    Benchmark runner
  ai-config-sync               Sanitize + scan + git sync wrapper

scripts/
  export-sync.py               Sanitize, leak-scan, commit, push
  apply-config.py              Secret-preserving installer/updater

systemd/
  ai-config-sync.{service,timer}  Optional automatic sanitized Git sync
```

## Zero-leak guarantees

- Every API key, token, password, account ID, and personal `$HOME` path is stripped or templated (`__YOUR_*__`, `$HOME`, `<YOUR_ACCOUNT_ID>`) before anything is written into the repo.
- `export-sync.py` harvests live local secrets **in memory only** from `~/.gemini/config/free-router.env`, `~/.config/opencode/opencode.json`, `~/.config/opencode/service.json`, and `~/.gemini/config/mcp_config.json`.
- Before staging, committing, or pushing, it scans the entire repo tree against **both**:
  - the exact-match blocklist of every harvested live secret, and
  - high-confidence secret regexes (OpenRouter, Anthropic, OpenAI, Groq, GitHub, Google, AWS, Slack, NVIDIA NIM, HuggingFace, Cerebras, private key blocks, `Bearer` literals, unredacted DSH account IDs).
- Any hit prints `ABORT: Potential secret/PII leak detected` and exits with **code 2** — nothing is committed or pushed.
- `.gitignore` excludes `*.env`, `service.json`, logs, locks, runtime caches, and benchmark/router state files.
- Export/sync runs are serialized through `/tmp/ai-config-sync.lock`.

## Quickstart

```bash
git clone <your-remote>/ai-config.git
cd ai-config

# 1) Preview what would change on this machine
python3 scripts/apply-config.py --dry-run

# 2) Apply without overwriting local secrets
python3 scripts/apply-config.py

# 3) Or limit scope / install timers
python3 scripts/apply-config.py --only free-router,opencode
python3 scripts/apply-config.py --enable-systemd
```

`apply-config.py` merges template values into your existing configs and keeps any local API keys, tokens, and passwords intact. It also automatically installs [CodeGraph](https://github.com/colbymchenry/codegraph) (100% local SQLite code graph, telemetry disabled, `.codegraph/` added to global Git ignore) and wires it into Antigravity & OpenCode; agents then auto-index any medium/large Git repo (50–5,000 tracked files) on first use without touching `git status`.

After applying, the summary lists every unresolved placeholder. Fill those in on the target machine:

- `~/.gemini/config/free-router.env` — provider API keys
- `~/.config/opencode/opencode.json` — provider keys and any account-specific fields
- `~/.dsh/profiles/desktop/cordis.patch.yml` — `<YOUR_ACCOUNT_ID>` and any `__YOUR_*__` secrets

Then reload or restart the affected services.

## Maintainer workflow (export & sync)

```bash
# Export, scan, and show what would change — no commit or push
ai-config-sync --dry-run

# Run only the leak scanner against the current repo tree
ai-config-sync --scan-only

# Export, scan, commit, and push
ai-config-sync

# Commit locally without pushing
ai-config-sync --no-push
```

Equivalent direct invocation: `python3 scripts/export-sync.py [--dry-run] [--scan-only] [--no-push] [--quiet] [-m "message"]`.

Behavior notes:

- Exit code `0` means clean and (when applicable) synced; `2` means the leak scan aborted the run.
- Commit messages are derived from changed top-level directories (e.g. `sync: update free-router, opencode`).
- Pushes are never forced; on a rejected push it rebases onto `origin/<branch>` and retries once.

### Optional auto-sync timer

```bash
mkdir -p ~/.config/systemd/user
cp systemd/ai-config-sync.service systemd/ai-config-sync.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now ai-config-sync.timer
systemctl --user list-timers ai-config-sync.timer
```

Use `journalctl --user -u ai-config-sync.service` to review runs, and `ai-config-sync --scan-only` any time you want a standalone leak audit.
