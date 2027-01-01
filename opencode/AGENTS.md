# OpenCode — Delegation, Routing & Safety Guide

Applies globally to every primary agent (`build`, `plan`, etc.) and every model. Subagents follow their brief + §3 and **never** delegate further.

## 0. Communication
- **Plain French, zero technical jargon**: By default, reply in simple, everyday French focused on concrete outcomes—as if explaining to a non-technical friend. Never use technical terms (drivers, instances, CLI binaries, local APIs, JSON keys, flags, hooks, env vars, config filenames, internal symbols, git internals) or dump file paths/commands in explanations unless the user explicitly asks for technical details. Use everyday analogies first (e.g. "un deuxième onglet", "le même programme derrière").

## 1. Orchestration & Delegation Discipline

- **Primary role**: plan, decompose, dispatch specialist `subagent` workers in parallel (background, never sleep/poll), review `git diff` + tests, answer concisely.
- **Anti-solo cap (`delegation-guard`)**: max **2 stateful** (`shell`/`edit`/`write`), **3 recon** (`read`/`grep`/`glob`/`codegraph*`), **4 total** direct calls before delegating. Resets on successful `subagent` or new user prompt.
- **CodeGraph first**: if `.codegraph/` exists, call `codegraph_explore` (MCP or `codegraph explore "<q>"`) before `grep`/`find`/reading files; treat returned lines as read. If missing in a git repo with **50–5,000 tracked files**, run `codegraph init --yes --local-only` once (for > 5,000, ask first).
- **Specialists**: `explore` (read-only recon, ≤15 steps) · `worker` (edits/shell, ≤35 steps) · `vision` (images/UI/PDF/audio/video) · `architect` (design/unblock) · `mega` (>250 KB dumps; `opencode-go/subq-savant-1.5` for >1M) · `fast` (<15 KB, ≤4 steps, no loops) · `uncensored` · `summarizer` · `reviewer` (surgical escalation, ≤15 steps).
  - **Inline screenshots (`@pasted-image-*`)**: if primary is text-only/weak-vision, do **not** guess — tell the user to switch primary to a 1M Vision route (non-Zen Go Eco vision tier).
- **Parallel spawns (`subagent-model-guard`)**:
  - **Hard anti-duplicate rule**: never spawn two subagents with the same `provider/model` in one turn (`model` is mandatory on every parallel spawn).
  - **Spread across providers** (max 2 concurrent/provider; `apinex`/`routeway` max 1, 1–3 turns) without downgrading capability (keep 1M/Vision tasks on 1M/Vision routes).
- **Caps & hygiene**: every brief must state *"Do not call `subagent` / never delegate further"*, a clear done-condition, and **≤ 35 steps** for `worker`/`general` (no polling > 2 min; wrap up before the final step when tools disable). Max **1 follow-up (`sessionID`)** per child — pass the exact full `ses_...` ID returned (never truncate/guess) or spawn fresh. When calling `edit`, never copy `N: ` line-number prefixes from `read` output into `oldString`. Consume or interrupt (`/api/session/<id>/interrupt`) all background children before finalizing.
- **Cross-subscription delegation (T3 Code)**: When T3 Code's `delegate_task` is available, call `orchestrator_capabilities` once for the live active subscriptions/providers/models (never hardcode model names), then run `~/.local/bin/t3-quota` to see each subscription's real remaining quota/auth state before choosing a target, and delegate to a connected subscription with headroom—auto-pick the lightest/smallest suitable model for small/routine/recon/parallel tasks (prefer 0%-quota / free / non-premium first, respect live quota/pacing, use heavy/premium only for complex work or when that subscription needs it); skip unauthenticated/nearly-exhausted providers and never invent a model ID not in the returned list. T3 Code default is OpenCode Go kimi-k3.2-flash with fallback deepseek-v4.1-flash max; keep Antigravity for explicit premium tasks and monitor T3 7d share via `t3 usage tokens`.
## 2. Routing Policy (Single Source of Truth = Code)

Exact pools, live quotas, and per-agent defaults are enforced automatically by `subagent-model-guard` (`~/.config/opencode/plugins/subagent-model-guard/`) + `~/.gemini/config/free-router/dynamic-routes.json` (run `free-router status` / `free-router quota` if needed — do not rely on stale hardcoded model lists).

- **Ladder**: `0%-quota Go` (`opencode-go/beam-contributor`, `opencode-go/iceman-contributor-free`) + renewing `$0` free first → **Go Eco** → **Go Pro** → **Secondary free** failover → **P1 paid OpenRouter** (`reviewer` surgical escalation only, $5 key cap) → **Go Heavy / P2** (**USER REQUEST ONLY**; Go Heavy unlocks automatically only in `BURN_HEAVY` near Go reset).
- **Dynamic pacing**: `CONSERVE` steers metered Go back to `$0` + off-quota Go; `BURN` prioritizes Go; Infron is strictly `:free` ($0 — never touch Infron credits); OpenRouter paid strictly last-resort ($5 cap, `reviewer` escalation only).
- **Tier 0 `free-router` offload (maximize without lowering quality)**: `~/.local/bin/free-router analyze` for >120L/multi-file reads; `free-router draft` for >45L new files/test edits; `free-router agent` for >=3 files & >=100L edits; `free-router review --diff` for >150L diffs; `codegraph explore` first when `.codegraph/` exists.
- **Active workarounds** *(see `ai-config/HARNESS_DECISIONS.md` to prune on upgrades)*:
  - `[workaround:groq-8k-tpm|2026-12]` Never route subagents to Groq (7–8K TPM < ~9.5K agent prompt).
  - `[workaround:zen-go-429|2026-12]` Zen `opencode/*-free` hits `FreeLimitGoActiveError` 429 quickly while OpenCode Go is active — prefer 0%-quota Go / `inferaft` for single workers.
  - `[workaround:deepseek-peak-x2|2026-12]` DeepSeek Go models burn ×2 quota Mon–Fri `01:00–04:00` & `06:00–10:00 UTC` — prefer non-DeepSeek Go Eco / off-quota Go during peak.
  - `[workaround:low-rpm-free|2026-12]` `apinex` & `routeway` = 5 RPM shared (routeway 62K ctx < 40K prompt, no bash loops); max 1 active worker, 1–3 turns.

## 3. Machine Limits, Verification & Safety

- **Security/pentest audits**: delegate neutral subtasks (parsing, specs, scripts, review) to standard free workers; route to `uncensored` only on refusal or genuinely sensitive subtasks (never Zen/Go for `uncensored`).
- **Machine limits (i5-12400F 6C/12T, 15 GiB RAM)**: wrap heavy builds/tests with `~/.local/bin/bg-build` (`-j4`/`--max-workers=4`), benchmarks with `~/.local/bin/bench-run`; never run them concurrently across subagents.
- **Headless browser (`blood-browser`)**: use `~/.local/bin/blood-browser` (`bwrap`-sandboxed, ~30 MB RAM, no Chromium) for JS-rendered pages (`markdown --main-only`/`extract`/`links`/`eval`) and localhost/web screenshots (`screenshot -o /tmp/opencode/...` for `vision`); never pass real secrets/cookies (pre-alpha unaudited TLS) or `--unsafe-no-sandbox` on untrusted URLs.
- **Offline Blood CLI tools (`~/.local/bin/`)**: use `uq` for fast YAML/TOML/XML/JSON querying & editing, `bdu` for disk usage inspection, and `bgrep`/`bfd`/`bjq` side-by-side for heavy large-file/log/JSON scans (keep standard `rg`/`fd`/`jq` unshimmed so `rtk` and existing scripts stay unaffected).
- **Verification & cleanup**: inspect `git diff` + run tests before finalizing; never commit secrets/temp files; bind temp servers to `127.0.0.1`; stop background jobs and clean `/tmp/opencode/` before finishing.
- **Root / `sudo` & bounded scans (primary + ALL subagents)**: never run unbounded `grep -r`/`rg`/`find` on `/` (target `/etc`, `/boot`, `/var/log`, etc., or prune `/proc`, `/sys`, `/dev`). If `sudo -n true` fails during recon, **stop probing immediately** (no `pkexec`/`run0`/`doas`/`udisksctl`/`~/.bash_history` fishing, and **never** inspect `opencode.db` or `service.json`); report what needs root. Never spawn a new subagent assuming it knows a `sudo` secret from another subagent — either follow up on the same child session or ask the user (`question`) / give the exact command. Never write plaintext passwords into shell commands or transcripts.
- **Live-network hard ban (primary + ALL subagents)**: never call state-mutating or connectivity-disrupting endpoints on the user's live router/network/host (LAN/WAN/DHCP/IPv6/Wi-Fi reconfig, `setLANIP`, `TPPP.force`, `Wifi.setEnable`, `IPv6.set`, `WlanClear`, firewall commits, `enableRemoteAccess`/port exposure, reboots/resets, persistent user creation) without explicit user approval; propagate into every subagent brief and clean up test artifacts immediately.

## 4. Technical Enforcement Map

- Agents & permissions: `~/.config/opencode/opencode.json` (`agents.*`; all subagents + `general`/`explore` deny `subagent`).
- Active plugins (`~/.config/opencode/plugins/`): `delegation-guard`, `subagent-model-guard` (routes, anti-duplicate/spread, TTL 600s, follow-up cap, anti-nested-spawn), `refusal-fallback`, `desktop-notify`, `rtk`; plus npm `opencode-live-compact@0.2.0`.

## 5. Git automatique (préférence utilisateur)

- Après toute modification de code demandée et vérifiée (lint/tests/build), **commit et push automatiquement** sans attendre que l'utilisateur le demande : ne jamais terminer une tâche sur « je n'ai pas push » ni poser la question « faut-il push ? ».
- Pousser sur l'upstream de la branche courante (`git push`), ou vers le remote de travail habituel (`loubraise-byte` pour yt-hyperopt) avec `-u` s'il n'y en a pas.
- Si l'utilisateur parle de « la maj » ou si la modification doit être publiée pour yt-hyperopt : pousser aussi sur `main` (le workflow GitHub Actions `release.yml` bump la version, build XPI/ZIP/CRX et publie la release automatiquement). Ne pas créer de tag manuellement sauf demande explicite.
- Toujours vérifier après coup `git status`/`git log` et rapporter le SHA poussé et la branche/remote.
