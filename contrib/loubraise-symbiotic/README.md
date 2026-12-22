# Loubraise Symbiotic Antigravity Configuration

Non-destructive contribution under `contrib/loubraise-symbiotic/` — **zero existing files modified**. All credentials use placeholders (`env.template`); zero live secrets included.

## What's Inside & Highlights RNK Can Adopt

1. **Ultra-compact `always_on` rule + on-demand skill (cuts cold-start tokens)**
   - `antigravity/rules/quota-optimizer.md` (**2.2 KB**, ~567 tok/turn) vs. a monolithic 10.5 KB `GEMINI.md` rule.
   - `antigravity/skills/quota-routing/SKILL.md` holds full CLI syntaxes, `/swarm` ladder, provider quotas, `HANDOFF.md`, and concurrent worktree workflows — loaded via progressive disclosure only when delegating (**0 fixed tokens/turn**).

2. **`bin/llm-free` v3.4 — Zero-dependency 6-provider Eco/Pro symbiotic router**
   - Unifies Google AI Studio (native REST `generateContent`), NVIDIA NIM, OpenRouter (`:free` only), Infron AI (`:free` only), Groq, and OpenCode Go (Eco/Pro auto-selection: `mimo-v2.6-pro`, `deepseek-v4.1-flash`, `mimo-v2.6-flash`).
   - Hard `$0` extra spend guard (`ensure_free_model`) before every network call: enforces `:free` on OpenRouter/Infron, free allowlist on Gemini, and blocks `deepseek-v4-pro` (EU/US hosting policy).
   - Smart `-t auto` routing (`>=100k chars` → `long`, `--diff`/code → `code`, `<350 chars` non-complex → `fast`), adaptive `--max-tokens` (`1024/2048/4096`), adaptive `--timeout` (`20s/30s/45s`).
   - **`--pipeline`**: fast specialist draft → complementary critic from a **different provider family** → returns **1 clean verified answer**.
   - **`--consensus`**: 2 distinct free providers in parallel for critical reviews.
   - **`--diff`**: attaches `git diff` (or `--cached`, capped at 120k chars).
   - Local cooldown circuit-breaker (`~/.cache/llm-free/cooldown.json`).

3. **`bin/dev-delegate` v2.1 — Zero-hang Palier 1A workspace CLI router**
   - Role-aware profiles: `scan`/`edit` (`dsh → codex → gemini-with-env`), `review` (`codex → dsh → gemini-with-env`), `huge` (`gemini-with-env → dsh → codex`).
   - Hard-kill `timeout -k 5` with adaptive defaults (`35s` `--read`, `120s` `--write`).
   - Smart timeout vs. `429` handling: retries `gemini-3.8-flash` on `429`, **skips retry and fails over immediately** on timeout (`124`/`137`).
   - Local cooldown circuit-breaker (`~/.cache/dev-delegate/cooldown.json`, 180s), `--verify` (`git status -s` + `git diff --stat`), `--max-lines` output cap (`120`), `--status`, and `--no-cache`.

4. **`bin/quota-status` — 1-command stack & budget dashboard**
   - Checks Antigravity guards (`useAiCredits`, `byok-secrets`, rule size, global MCP count, active hooks, `agy-guard`, `bg-build`/`bench-run`), Palier 1A CLIs + cooldowns, Palier 1B 6 APIs + cooldowns, and live OpenRouter `auth/key` budget (`spend_usd`, `limit_remaining`). Optional `--bench`.

5. **Native Lifecycle Hooks (`antigravity/hooks/`)**
   - `safety_guard.py` (`PreToolUse`): blocks direct reads/prints of `~/.gemini/.env`, `~/.dsh/.credentials.yaml`, `~/.config/antigravity/byok-secrets.json`, and `*_API_KEY` env vars (including `OPENCODE_GO_API_KEY`).
   - `compact_reminder.py` (`PreInvocation`): UI-only (`user_markdown`, 0 model tokens) `/compact` alert at 120/240/400 KB. **Disabled** in `hooks.json` when `antigravity-quota-guard` (`agy-guard`) is installed to avoid duplicate banners.

## Quick Setup (Optional)

1. Copy `env.template` to `~/.gemini/.env` (`chmod 600`) and fill your keys.
2. Copy `bin/*` to `~/.local/bin/` (`chmod 755`).
3. Merge desired items from `antigravity/` into `~/.gemini/config/`.
4. Keep `global` `mcp_config.json` lean (note: CodeGraph from `main` commit `3427b97` is not configured in this snapshot and can be combined cleanly alongside these rules).

## Compatibility Note

- Zero dependencies (Python 3 stdlib + Bash).
- Preserves existing `RNK123/ai-config` files completely untouched.
