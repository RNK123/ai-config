---
name: budget-models
description: >-
  Model catalog, per-model allowances, peak windows, and RPD/token caps for OpenCode Go,
  Inferaft, Infron AI, and OpenRouter.
---

# OpenCode Go
## off_quota
- beam-contributor: $0 (off-quota), unlimited, ctx 1048576, peak *2=False, ZDR=False
- iceman-contributor-free: $0 (off-quota), unlimited, ctx 1048576, peak *2=False, ZDR=False
## eco
- claude-haiku-5-5: $15.0/mo, ~1500 turns/5h, ctx 1000000, peak *2=False, ZDR=False
- deepseek-v4.1-flash: $100.0/mo, ~9523 turns/5h, ctx 1000000, peak *2=True, ZDR=True
- glm-5.3: $200.0/mo, ~1388 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- glm-5.3-flash: $60.0/mo, ~3692 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- gpt-6-luna: $15.0/mo, ~1500 turns/5h, ctx 1050000, peak *2=False, ZDR=False
- hy4: $60.0/mo, ~1064 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- hy4-flash: $100.0/mo, ~18832 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- longcat-2.5: $60.0/mo, ~2857 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- mimo-v2.6-flash: $60.0/mo, ~8571 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- minimax-m3: $60.0/mo, ~1739 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- minimax-m3.1-flash: $20.0/mo, ~1481 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- muse-ember-1.1: $60.0/mo, ~10434 turns/5h, ctx 1048576, peak *2=False, ZDR=False
- qwen3.7-plus: $60.0/mo, ~1666 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- qwen3.8-flash: $30.0/mo, ~2409 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- subq-savant-1.5: $60.0/mo, ~6000 turns/5h, ctx 4194304, peak *2=False, ZDR=False
## pro
- deepseek-v4-pro: $15.0/mo, ~358 turns/5h, ctx 1000000, peak *2=True, ZDR=True
- deepseek-v4.1-flash-fast: $20.0/mo, ~952 turns/5h, ctx 1000000, peak *2=True, ZDR=True
- gpt-5.6-luna: $15.0/mo, ~681 turns/5h, ctx 1050000, peak *2=False, ZDR=False
- kimi-k3.1-pro: $60.0/mo, ~300 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- kimi-k3.2-flash: $15.0/mo, ~714 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- mimo-v2.6-pro: $15.0/mo, ~732 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- minimax-m4: $15.0/mo, ~236 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- step-5: $15.0/mo, ~194 turns/5h, ctx 1000000, peak *2=False, ZDR=True
## reviewer
- glm-5.4: $15.0/mo, ~104 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- qwen4-max: $15.0/mo, ~148 turns/5h, ctx 1000000, peak *2=False, ZDR=True
## heavy
- gemini-4-argon: $15.0/mo, ~42 turns/5h, ctx 1048576, peak *2=False, ZDR=False
- glm-5.3-fast: $20.0/mo, ~69 turns/5h, ctx 1000000, peak *2=False, ZDR=True
- grok-4.7: $15.0/mo, ~63 turns/5h, ctx 500000, peak *2=False, ZDR=False
- kimi-k3: $15.0/mo, ~50 turns/5h, ctx 1048576, peak *2=False, ZDR=True
- kimi-k3.1-pro-fast: $20.0/mo, ~50 turns/5h, ctx 1048576, peak *2=False, ZDR=True

## Dynamic quota pacing
OpenCode Go Eco pacing uses sustainable remaining daily rate (>= 2.2%/d, widened 8% monthly / 10% weekly margins, and early-cycle spike guard) so Go Eco stays active smoothly until monthly reset.
DEEPSEEK_OPENCODE_GO_RPM=25
DEEPSEEK_OPENCODE_GO_PRIMARY_RPD=250
DEEPSEEK_INFRON_PRIMARY_RPD=700
DEEPSEEK_OPENROUTER_PAID_RPD=25
DEEPSEEK_INFERAFT_5H_TOKENS=2000000
DEEPSEEK_INFERAFT_DAILY_TOKENS=5000000

## Inferaft
Free `deepseek-v4.1-flash` only (1M ctx, vision, tools): 5M tokens/day (UTC), 2M tokens per 5h rolling window.

## Infron AI
Free :free models only ($0 guaranteed, 1000 RPD shared); paid/credit Infron models are strictly excluded across all routing and fallback chains.

## OpenRouter
Free tier 1000 RPD; paid cap $5 (strictly last-resort fallback only on non-paid exhaustion, $0.25 floor, 25 RPD hard cap; meta/muse-glimmer-1.5 reserved for explicit on-demand 1M multimodal use).
