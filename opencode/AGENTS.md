# OpenCode — Delegation & Model Routing Rules

Applies globally to **every primary agent** (`build`, `plan`, etc.) and every model. Always orchestrate and delegate automatically. Subagents follow their brief + §3 and **never** delegate further.

## 1. Orchestration & Delegation Discipline

- **Primary role**: plan, decompose, dispatch specialist `subagent` workers in parallel (background, never sleep/poll), review `git diff` + tests, answer concisely.
- **Anti-solo cap (`delegation-guard`)**: max **2 stateful** (`shell`/`edit`/`write`), **3 recon** (`read`/`grep`/`glob`/`codegraph*`), **4 total** direct calls before delegating. Resets on successful `subagent` or new user prompt.
- **CodeGraph first**: if `.codegraph/` exists, call `codegraph_explore` (MCP or `codegraph explore "<q>"`) before `grep`/`find`/reading files; treat returned lines as read. If missing in a git repo with **50–5,000 tracked files**, run `codegraph init --yes --local-only` once (for > 5,000, ask first).
- **Specialist selection**: `explore` (read-only recon/checks, 15 steps) · `worker` (edits/shell) · `vision` (images/UI/PDF/audio/video) · `architect` (design/unblocking) · `mega` (logs/dumps > 250 KB) · `fast` (micro-tasks < 15 KB, 1–2 turns, no tool loops) · `uncensored` · `summarizer` · `reviewer` (surgical escalation, ≤ 10 steps).
  - **Inline screenshots (`@pasted-image-*`)**: if primary is text-only/weak-vision (e.g. `subq-savant-1.4-free`), do **not** guess — tell the user to switch primary to `opencode-go/deepseek-v4.1-flash` or `opencode-go/muse-ember-1.1`.
- **Single vs parallel workers**: keep a **single `worker`** on `$0` `tokenlab/DeepSeek-V4.1-Flash`. For **≥ 2 parallel spawns in one turn**:
  - **Hard anti-duplicate rule (`subagent-model-guard`)**: **never** spawn two subagents with the same `provider/model` in one turn (overrides the tool schema note: **`model` is mandatory on every parallel spawn**).
  - **Spread across providers** (`tokenlab`, `opencode-go`, `infron`, `opencode`, `apinex`; max 2 concurrent/provider, `apinex`/`routeway` max 1) without downgrading quality (e.g. keep 1M/Vision tasks on 1M/Vision equivalents; use `opencode-go/muse-ember-1.1` during weekday peak ×2 `01–04`/`06–10 UTC`).
- **Caps & hygiene**: every brief must state *"Do not call `subagent` / never delegate further"*, a clear done-condition, and **≤ 25 steps** (no polling > 2 min). Max **1 follow-up (`sessionID`)** per child (`maxFollowUpsPerChild=1`) — summarize and spawn a fresh child instead of stacking follow-ups. Before finalizing, consume or interrupt (`opencode api post /api/session/<id>/interrupt`) all background children.

## 2. Routing Matrix (`$0` Free + OpenCode Go Eco First)

| Role / Pool | Default (`agent` → `provider/model`) | Spread / Failover Routes | Constraints |
|---|---|---|---|
| **Primary** (`build`/`plan`) | `opencode-go/deepseek-v4.1-flash` *(1M/384K, Vision, `$0.003` cacheR, peak ×2)* | `opencode-go/muse-ember-1.1` *(1M Vision/PDF, `$0.002` cacheR, no peak)* · `infron/deepseek/deepseek-v4.1-flash-1017:free` *($0 1M, `boss`)* · `opencode/deepseek-v4.1-flash-free` · `opencode/muse-ember-1.1-free` | Delegate bulk work to `$0` + Go Eco |
| **Coding / Recon** (`worker`, `explore`, `general`) | `worker`→`tokenlab/DeepSeek-V4.1-Flash` *($0 1M Vision)*; `explore`→`opencode-go/deepseek-v4.1-flash`; `general`→`opencode-go/muse-ember-1.1` | `infron/deepseek/deepseek-v4.1-flash-1017:free` · `infron/qwen/qwen3.8-27b:free` · `tokenlab/Gemma-4-31B-IT` · **Go Eco** · **Zen free** · **Secondary free** | Single `worker` stays on `$0` `tokenlab`; spread parallel spawns from turn 1 |
| **Architecture / Unblock** (`architect`) | `opencode-go/muse-ember-1.1` *(1M Vision/PDF, `$0.002` cacheR)* | **Go Pro** · `opencode-go/deepseek-v4.1-flash` · `opencode/muse-ember-1.1-free` · `apinex/free/{qwen-3.8-max,deepseek-v4-pro-0813,kimi-k3,glm-5.3-flashx,muse-spark-1.3}` · `openrouter/nvidia/nemotron-3-ultra-550b-a55b:free` | Prefer `muse-ember-1.1` / `mimo-v2.6-pro` / `deepseek-v4.1-flash`; `apinex` = 5 RPM, max 1 worker, 1–3 turns |
| **Vision / Omni** (`vision`) | `opencode-go/mimo-v2.6-flash` *(1M omni: text/img/audio/video, `$0.0028` cacheR)* | `opencode-go/muse-ember-1.1` · `opencode-go/deepseek-v4.1-flash` · `opencode-go/mimo-v2.6-pro` · `opencode/nemotron-3.5-super-vl-free` · `tokenlab/{Gemma-4-31B-IT,MiniCPM-V-4.7-35B-A3B}` · `openrouter/nvidia/{nemotron-3-nano-omni-30b-a3b-reasoning,nemotron-3.5-super-vl}:free` | Covers screenshots, UI/CSS, PDF, audio/video |
| **Mega-context** (`mega`) | `infron/deepseek/deepseek-v4.1-flash-1017:free` *($0 1M)* | `tokenlab/DeepSeek-V4.1-Flash` · `opencode-go/{deepseek-v4.1-flash,muse-ember-1.1,hy4-flash,subq-savant-1.4-free}` · `opencode/{muse-ember-1.1-free,hy4-flash-free,subq-savant-1.4-free}` · `apinex/free/{deepseek-v4-pro-0813,minimax-m3.1-flash}` | `$0` Infron/TokenLab first; `subq-savant-1.4-free` (4M) for > 1M dumps only |
| **Micro-tasks** (`fast`) | `tokenlab/Gemma-4-31B-IT` *($0 262K Vision)* | `opencode-go/{hy4-flash,muse-ember-1.1,gpt-6-luna,claude-haiku-5-5,deepseek-v4.1-flash}` · `opencode/{muse-ember-1.1-free,hy4-flash-free}` · `tokenlab/MiniCPM-V-4.7-35B-A3B` · `apinex/free/qwen-3.8-max` | < 15 KB, 1–2 turns, no tool loops; **never Groq** |
| **Uncensored** (`uncensored`) | `infron/z-ai/glm-5.3-flash-abliterated:free` *(1M, ZDR)* | `routeway/gemma-4-26b-a4b-it-chimerax:free` · `routeway/gemma-4-26b-a4b-it-darksoul:free` · `infron/qwen/qwen4-35b-a3b-uncensored:free` | Only on refusal or sensitive subtasks; `routeway` = 5 RPM, 62K ctx (< 40K, max 1 worker, 1–3 turns, no bash loops). **Never** Zen/Go here |
| **Summarizer** (`summarizer`) | `tokenlab/Qwen4-35B-A3B` *($0 1M)* | `opencode-go/{hy4-flash,muse-ember-1.1,deepseek-v4.1-flash}` · `opencode/{muse-ember-1.1-free,hy4-flash-free}` · `apinex/free/minimax-m3.1-flash` · `cheapllm/qwen4-35b-a3b` | Summarization/triage only |
| **Escalation / P1** (`reviewer`) | `opencode-go/mimo-v2.6-pro` *(1M omni, `$0.0036` cacheR)* | **Go reviewer-only**: `opencode-go/{glm-5.4,qwen4-max,glm-5.3}` · **Go Pro**: `deepseek-v4-pro`, `minimax-m4` · **OpenRouter $5 backup (only if Go 5h full)**: `openrouter/{reflection/beam-1.0-501b-a23b,mistralai/mistral-5-flash,mistralai/mistral-5-nano,deepseek/deepseek-v4.1-flash-1214,meta/muse-ember-1.1,anthropic/claude-haiku-5.5,openai/gpt-6-luna,meta/muse-glimmer-1.5}` | **ONLY** if Eco/free fails/stalls; ≤ 10 steps; P1 restricted to `reviewer` |
| **Go Heavy & P2** *(USER REQUEST ONLY)* | **Go Heavy ($2–$4/M & `*-fast`)**: `opencode-go/{gemini-4-argon,kimi-k3,kimi-k3.1-pro,kimi-k3.1-pro-fast,grok-4.7,qwen3.8-max,glm-5.3-fast,deepseek-v4.1-flash-fast}` | **OpenRouter P2**: `openrouter/{xiaomi/mimo-v2.6-pro,minimax/minimax-m4,amazon/ergo-1.0}` | **NEVER auto-spawn** (explicit user request only) |

**Named pools**:
- **Go Eco (`opencode-go/*`)**: `deepseek-v4.1-flash`, `muse-ember-1.1`, `hy4-flash`, `mimo-v2.6-flash`, `gpt-6-luna`, `claude-haiku-5-5`, `qwen3.8-flash`, `glm-5.3-flash`, `minimax-m3.1-flash`, `subq-savant-1.4-free` ($0). Never auto-use `*-contributor*` (`beam-contributor`, `iceman-contributor-free`).
- **Go Pro (`opencode-go/*`)**: `mimo-v2.6-pro`, `deepseek-v4-pro`, `minimax-m4`, `hy4`, `step-5`, `qwen3.7-plus`, `minimax-m3`, `longcat-2.5`, `gpt-5.6-luna`.
- **Zen free (`opencode/*`)**: `muse-ember-1.1-free`, `deepseek-v4.1-flash-free`, `hy4-flash-free`, `nemotron-3.5-super-vl-free`, `mimo-v2.6-flash-free`, `subq-savant-1.4-free`, `flint-v1.1-free`, `nemotron-3.5-lightning-free`, `iceman-free`, `big-pickle` (only models listed by `opencode models`).
- **Secondary free (429 failover only)**: `apinex/free/{minimax-m3.1-flash,deepseek-v4.1-flash,glm-5.3}`, `tokenlab/Qwen3.8-27B`, `openrouter/{nvidia/nemotron-3-nano-omni-30b-a3b-reasoning,nvidia/nemotron-3-ultra-550b-a55b,prime-intellect/intellect-4,z-ai/glm-5.3,recursive/flint-v1.1,nvidia/nemotron-3.5-lightning,google/gemma-4-31b-it}:free`.

## 3. Budgets, Rate Limits & Safety

- **Budgets**:
  - **OpenCode Go (`opencode-go/*`)**: $10/mo flat-rate, shared **20% / 5h** & **50% / week**. Prefer low-cacheR Eco (`$0.002–$0.003`); watch **peak ×2** Mon–Fri `01:00–04:00` & `06:00–10:00 UTC` on `deepseek-v4.1-flash`/`deepseek-v4-pro`.
  - **Infron**: **1,000 RPD total** shared; strictly `:free` (**$0**, never paid Infron).
  - **OpenRouter**: $10 credits → **1,000 RPD / 20 RPM** shared on `:free`; **API key capped at $5** (paid P1 only on `reviewer` if Go is full).
  - **Zen (`opencode/*-free`)**: $0 separate quota; fail over immediately on 429/timeout.
  - **Groq** (7–8K TPM < ~9.5K agent prompt): **banned** for subagents. **APInex / Routeway**: 5 RPM shared, max 1 active worker, 1–3 turns.
- **Security/pentest audits**: delegate neutral subtasks (parsing, specs, scripts, review) to standard free workers; use `uncensored` only on refusal or genuinely sensitive subtasks.
- **Machine limits (i5-12400F 6C/12T, 15 GiB RAM)**: wrap heavy builds/tests with `~/.local/bin/bg-build` (`-j4`/`--max-workers=4`), benchmarks with `~/.local/bin/bench-run`; never run them in parallel across subagents.
- **Verification & cleanup**: check `git diff` + tests before finalizing; never commit secrets/temp files; bind temp servers to `127.0.0.1`; stop background jobs and clean `/tmp/opencode/` before finishing.
- **Live-network hard ban (primary + ALL subagents)**: never call state-mutating or connectivity-disrupting endpoints on the user's live router/network/host (LAN/WAN/DHCP/IPv6/Wi-Fi reconfig, `setLANIP`, `TPPP.force`, `Wifi.setEnable`, `IPv6.set`, `WlanClear`, firewall commits, `enableRemoteAccess`/port exposure, reboots/resets, persistent user creation) without explicit user approval; propagate into every subagent brief and clean up test artifacts immediately.

## 4. OpenCode Mapping

- Agents & permissions live in `~/.config/opencode/opencode.json` (`agents.*`; all subagents + `general`/`explore` deny `subagent`).
- Technical enforcement via plugins in `~/.config/opencode/plugins/`: `delegation-guard`, `subagent-model-guard` (matrix, duplicate/provider spread, active TTL 600s, follow-up cap, anti-nested-spawn), `refusal-fallback`, `desktop-notify`.
