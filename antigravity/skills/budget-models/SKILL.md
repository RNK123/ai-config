---
name: budget-models
description: >-
  Model catalog, per-model allowances, peak windows, and RPD caps for OpenCode Go,
  Infron AI, and OpenRouter. Load before invoking Go Heavy models or last-resort
  paid OpenRouter models.
---

# OpenCode Go, Free Pools & Paid OpenRouter Catalog

Use **OpenCode Go Eco/Pro** (`opencode run -m opencode-go/...` or via `free-router`) freely — it is a flat-rate subscription with generous per-model monthly allowances. Reserve **paid OpenRouter** (`openrouter/meta/muse-glimmer-1.5`) strictly as a last resort when Go + `free-router` + `Helium`/`Neon` fail or saturate.

## OpenCode Go (`opencode-go/*`)
- **Quota**: \$10/mo flat subscription, shared allowance (**20% / rolling 5 h**, **50% / week**, Mon 00:00 UTC reset). Each model has its own monthly API-equivalent cap (\$15–\$200/mo); 5h turn estimates below assume a typical 50K cached + 5K uncached + 2K output coding turn.
- **Free-on-Go (\$0, off-quota)**: `subq-savant-1.4-free` (4M PDF+img, ZDR). Never auto-use `*-contributor*` (`training=true`).
- **Go Eco (≥ 1,000 turns / 5 h — use freely)**:
  - `hy4-flash` (\$100/mo, ~18,800 turns/5h, 1M img)
  - `muse-ember-1.1` (\$60/mo, ~10,400 turns/5h, 1M PDF+img+video, \$0.002 cacheR)
  - `deepseek-v4.1-flash` (\$100/mo, ~9,500 turns/5h, 1M img, \$0.003 cacheR; *peak ×2 Mon–Fri 01–04 & 06–10 UTC → ~4,750/5h*)
  - `mimo-v2.6-flash` (\$60/mo, ~8,570 turns/5h, 1M audio+img+video, \$0.0028 cacheR)
  - `glm-5.3` (**\$200/mo**, ~1,390 turns/5h, 1M flagship coding, ZDR)
  - Also Eco: `glm-5.3-flash` (\$60/mo), `longcat-2.5` (\$60/mo), `qwen3.8-flash` (\$30/mo), `minimax-m3` (\$60/mo), `qwen3.7-plus` (\$60/mo), `claude-haiku-5-5`, `gpt-6-luna`, `minimax-m3.1-flash`, `hy4` (\$60/mo).
- **Go Pro (~195–950 turns / 5 h — use freely for coding/archi/review)**:
  - `deepseek-v4.1-flash-fast` (\$20/mo, ~950/5h, *peak ×2*), `mimo-v2.6-pro` (~730/5h, 1M omni), `kimi-k3.2-flash` (~715/5h, 1M img+video), `gpt-5.6-luna` (~680/5h), `deepseek-v4-pro` (~360/5h, *peak ×2*), `kimi-k3.1-pro` (**\$60/mo**, ~300/5h, 1M img+video), `minimax-m4` (~235/5h), `step-5` (~195/5h).
- **Go Reviewer (~100–150 turns / 5 h)**: `qwen4-max` (~148/5h), `glm-5.4` (~104/5h, 1M PDF+img) — surgical escalation only.
- **Go Heavy Denylist (< 90 turns / 5 h)**: **Never** auto-spawn `qwen3.8-max` (~86/5h), `glm-5.3-fast` (~69/5h), `grok-4.7` (~63/5h), `kimi-k3` (~50/5h), `kimi-k3.1-pro-fast` (~50/5h), or `gemini-4-argon` (~42/5h) without explicit user request.
- **`free-router` caps**: `DEEPSEEK_OPENCODE_GO_RPM=25`, `DEEPSEEK_OPENCODE_GO_PRIMARY_RPD=250` (soft load-balance), `DEEPSEEK_OPENCODE_GO_RPD=0` (no hard cap; real 429 fails over automatically to \$0 pools).

## Infron AI
- `:free` only (\$0), **1,000 RPD total** shared across all Infron models (`DEEPSEEK_INFRON_PRIMARY_RPD=700` keeps headroom).

## OpenRouter
- **Free tier**: **1,000 RPD / 20 RPM** shared account-wide `:free` counter (failures count).
- **Paid cap**: API key hard-capped at **\$5 spend** (`DEEPSEEK_OPENROUTER_PAID_RPD=25`).
- **Last-resort paid model**: `openrouter/meta/muse-glimmer-1.5` (30B dense, 1M ctx/out, text + image + video, **\$0.30/\$1.20**, \$0.04 cacheR; max **1–2 calls**, never in a `/swarm` loop).
