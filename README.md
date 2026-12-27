# ai-config

Sanitized, secret-free snapshot of a multi-tool AI coding stack: Antigravity, a Tier 0 `$0` free-router MCP/CLI, OpenCode, DeepSeek Harness (dsh), plus resource/benchmark wrappers and sync tooling.

Nothing here contains live credentials. Config files are exported as templates and rehydrated on each machine by `scripts/apply-config.py`, which preserves your local secrets.

## Layout

```
antigravity/
  GEMINI.md                    Global agent rules
  agy-guard.json               Quota-guard configuration
  hooks.json                   Lifecycle hooks (RTK, rule-guard, fast-syntax-check)
  hooks/                       PreToolUse/PreInvocation/PostToolUse hook scripts
  skills/                      On-demand skills (swarm-routing, budget-models, blood-browser)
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
                               refusal-fallback, rtk, subagent-model-guard

rtk/
  config.toml                  RTK CLI output compression config

git-hooks/
  post-{commit,merge,checkout} Non-blocking global hooks chaining local hooks
  codegraph-auto-sync.sh       Detached flock-guarded CodeGraph auto-sync

dsh/
  cordis.patch.yml.template    DeepSeek Harness profile patch

bin/
  bg-build                     Background build wrapper
  bench-run                    Benchmark runner
  blood-browser                bwrap-sandboxed headless browser wrapper
  ai-config-sync               Sanitize + scan + git sync wrapper
  ai-config-verify             Full stack verification wrapper
  ai-config-update-devtools    Adaptive devtools auto-updater (staged smoke tests + rollback)

scripts/
  export-sync.py               Sanitize, leak-scan, commit, push
  apply-config.py              Secret-preserving installer/updater
  verify-stack.py              Cross-layer parity, invariants & health verifier
  update-devtools.py           Staged smoke-tested devtool updater + pin sync + rollback

systemd/
  ai-config-sync.{service,timer}  Optional automatic sanitized Git sync
  ai-config-devtools-update.{service,timer}  Daily devtools auto-update + adaptation radar
```

## Zero-leak guarantees

- Every API key, token, password, account ID, and personal `$HOME` path is stripped or templated (`__YOUR_*__`, `$HOME`, `<YOUR_ACCOUNT_ID>`) before anything is written into the repo.
- `export-sync.py` harvests live local secrets **in memory only** from `~/.gemini/config/free-router.env`, `~/.config/opencode/opencode.json`, `~/.config/opencode/service.json`, `~/.gemini/config/mcp_config.json`, and `~/.dsh/profiles/desktop/cordis.patch.yml` (including `DSH_OPENCODE_GO_ACCOUNT_*` IDs and any literal YAML secrets).
- Every exported payload **and** the existing repository tree are sanitized and scanned **before writing a single byte** into the repo, then written atomically via sibling temp files + `os.replace()`.
- Before staging, committing, or pushing (and again after any `git pull --rebase` before retrying a push), it scans the full repo tree against **both**:
  - the exact-match blocklist of every harvested live secret, and
  - high-confidence secret regexes (OpenRouter, Anthropic, OpenAI, Groq, xAI, Perplexity, GitHub, GitLab `glpat-`, npm `npm_`, PyPI `pypi-`, Google API & OAuth `ya29.`, AWS, Slack incl. `xoxe-`, NVIDIA NIM, HuggingFace, Cerebras, 3-part JWT, private key blocks, `Bearer` literals, basic-auth URLs, unredacted DSH account IDs).
- Any hit (including unexpected unignored symlinks or non-UTF-8/binary files) prints `ABORT: Potential secret/PII leak detected` and exits with **code 2** — nothing is written, committed, or pushed.
- `.gitignore` excludes `*.env`, `service.json`, logs, locks, runtime caches, and benchmark/router state files.
- Export/sync runs are serialized through `${XDG_RUNTIME_DIR}/ai-config-sync.lock` (fallback `/tmp/ai-config-sync-<uid>.lock`), opened with `O_CREAT | O_RDWR | O_NOFOLLOW` mode `0600`.

## Quickstart

```bash
git clone <your-remote>/ai-config.git
cd ai-config

# 1) Preview what would change on this machine
python3 scripts/apply-config.py --dry-run

# 2) Apply without overwriting local secrets
python3 scripts/apply-config.py

# 3) Or limit scope / install timers (`rtk` is also selectable standalone)
python3 scripts/apply-config.py --only free-router,opencode
python3 scripts/apply-config.py --only rtk
python3 scripts/apply-config.py --enable-systemd
```

`apply-config.py` merges template values into your existing configs using atomic writes (`0600` from creation on secret files) and refuses to overwrite malformed local JSON. It installs `bin/{bg-build,bench-run,blood-browser,ai-config-sync,ai-config-verify,ai-config-update-devtools}`, `rtk` config (`--only rtk` or via `devtools`, alongside SHA-256-pinned offline Blood CLIs `uq`, `bgrep`, `bfd`, `bjq`, `bdu` installed side-by-side), and `systemd/` units (`free-router-*`, `ai-config-sync.{service,timer}`, and `ai-config-devtools-update.{service,timer}`); `--enable-systemd` reloads `systemd --user` and enables/starts all installed timers. Use `--upgrade-devtools` for atomic pinned upgrades with `.prev` backups. Downloaded devtool release archives are extracted with strict path/symlink validation, verified against published SHA-256 digests when available (failing on mismatch), and `mold` is swapped atomically with rollback. It also automatically installs [CodeGraph](https://github.com/colbymchenry/codegraph) (100% local SQLite code graph, telemetry disabled, `.codegraph/` added to global Git ignore) and wires it into Antigravity & OpenCode; agents then auto-index any medium/large Git repo (50–5,000 tracked files) on first use without touching `git status`. The daily `ai-config-devtools-update` timer runs `ai-config-update-devtools --sync-pins --notify`, which re-verifies upstream SHA-256 digests, smoke-tests each staged binary before an atomic live swap (`.prev` backup + `--rollback`), raises flag-drift/adaptation alerts, and auto-bumps the pins in `scripts/apply-config.py` only after the offline test suite passes.

Note: the local Antigravity MCP UI plugin `free-router-dashboard` is mirrored in `antigravity/plugins/free-router-dashboard/` and deployed to `~/.gemini/config/plugins/free-router-dashboard/` by `apply-config.py` (`antigravity/plugins.json` tracks external public plugin remotes such as `antigravity-quota-guard`).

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

# Run the full stack verifier (or direct script)
ai-config-verify
python3 scripts/verify-stack.py
```

Equivalent direct invocation: `python3 scripts/export-sync.py [--dry-run] [--scan-only] [--no-push] [--quiet] [-m "message"]`.

Behavior notes:

- Exit code `0` means clean and (when applicable) synced; `2` means the leak scan aborted the run.
- Commit messages are derived from changed top-level directories (e.g. `sync: update free-router, opencode`).
- Pushes are never forced; on a rejected push it rebases onto `origin/<branch>` and retries once (aborting cleanly on rebase conflicts and refusing automatic rebase on detached `HEAD`).
- `bg-build` (exclusive `flock -o -x`, opt-in parallel via `BG_BUILD_ALLOW_PARALLEL=1`) and `bench-run` (exclusive `flock -o -x`) coordinate via `${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/agy-perf.lock` so heavy builds, tests, and benchmarks never overlap.

### Optional auto-sync timer

```bash
mkdir -p ~/.config/systemd/user
cp systemd/ai-config-sync.service systemd/ai-config-sync.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now ai-config-sync.timer
systemctl --user list-timers ai-config-sync.timer
```

Use `journalctl --user -u ai-config-sync.service` to review runs, and `ai-config-sync --scan-only` any time you want a standalone leak audit.
