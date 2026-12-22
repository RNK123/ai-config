---
name: budget-models
description: >-
  Model catalog, pricing, peak windows, and RPD caps for OpenCode Go, Infron AI,
  and OpenRouter (Tier 2.5 escalation). Load before invoking opencode-go/* or
  paid OpenRouter models.
---

# Tier 2.5 Budget, Rate Limits & Escalation Catalog

Use `opencode run -m opencode-go/...` first; fall back to paid `openrouter/meta/muse-glimmer-1.5` only as a last resort when OpenCode Go + `free-router` + `Helium`/`Neon` fail or saturate.

## OpenCode Go (`opencode-go/*`)
- **Quota**: \$10/mo flat subscription, unified shared quota (**20% max / rolling 5 h**, **50% / week**).
- **Best-value models**:
  - `opencode-go/deepseek-v4.1-flash`: 1M Vision, \$0.15/\$0.60, **\$0.003 cacheR** *(peak ×2 Mon–Fri 01–04 & 06–10 UTC)*.
  - `opencode-go/muse-ember-1.1`: 1M PDF + image + video, \$0.07 / **\$0.002 cacheR**.
  - `opencode-go/mimo-v2.6-flash`: 1M audio + image + video, \$0.14 / **\$0.0028 cacheR**.
  - `opencode-go/mimo-v2.6-pro`: >1T 1M omni, \$0.435 / **\$0.0036 cacheR**.
- **Denylist**: **Never** auto-spawn heavy Go models (\$2–\$4/M: `gemini-4-argon`, `kimi-k3*`, `grok-4.7`, `qwen3.8-max`, `*-fast`) without explicit user request.
- **`free-router` cap**: `DEEPSEEK_OPENCODE_GO_PRIMARY_RPD=45` (soft primary load-balancing across `ask`/`draft`/`analyze`/`mega`/`agent` via direct HTTP `OPENCODE_GO_API_KEY` + `x-opencode-session`), `DEEPSEEK_OPENCODE_GO_RPD=80` hard daily cap (Eco/Pro allowlist, demotes cleanly to priority fallback ahead of paid OpenRouter).

## Infron AI
- `:free` only (\$0), **1,000 RPD total** shared across all Infron models (`DEEPSEEK_INFRON_PRIMARY_RPD=700` keeps headroom).

## OpenRouter
- **Free tier**: **1,000 RPD / 20 RPM** shared account-wide `:free` counter (failures count).
- **Paid cap**: API key hard-capped at **\$5 spend** (`DEEPSEEK_OPENROUTER_PAID_RPD=25`).
- **Last-resort paid model**: `openrouter/meta/muse-glimmer-1.5` (30B dense, 1M ctx/out, text + image + video, **\$0.30/\$1.20**, \$0.04 cacheR; max **1–2 calls**, never in a `/swarm` loop).
