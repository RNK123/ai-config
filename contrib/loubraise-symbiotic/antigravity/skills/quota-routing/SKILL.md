---
name: quota-routing
description: Detailed non-interactive CLI protocols, /swarm worker ladder, provider rate limits, HANDOFF.md/worktree workflow, and flags for dev-delegate v2.1 and llm-free v3.4 (6-provider Eco/Pro symbiotic auto-router incl. OpenCode Go). Load when delegating outside direct Antigravity tools or coordinating /swarm.
---

# Quota Routing — Architecture symbiotique (0 \$ extra / 0 quota AGY)

Charge cette skill lors d'une délégation Palier 1A/1B ou d'une session `/swarm`. Proportionne strictement l'outil à la tâche et exige toujours des sorties compactes (`fichier:ligne + 1 ligne`).
Références téléchargées (`RNK123/ai-config/antigravity`) : `~/.gemini/config/references/rnk123-antigravity/`.

## Palier 1A — Workspace CLIs (`dev-delegate` v2.1)

Profils par rôle, hard-kill `timeout -k 5` (`35s` `--read`, `120s` `--write`), circuit-breaker (`~/.cache/dev-delegate/cooldown.json`, `180s`), `--max-lines 120` (`0` = illimité) et `--verify` :

- **Scan / exploration rapide** (`dsh` → `codex` → `gemini`) :
  `dev-delegate --profile scan --read "<tâche + format court>"`
- **Édition / tests / fix** (`dsh` → `codex` → `gemini`, inclut `git status -s` + `git diff --stat`) :
  `dev-delegate --profile edit --write --verify "<objectif, fichiers, vérif>"`
- **Revue / refactor délicat** (`codex` → `dsh` → `gemini`) :
  `dev-delegate --profile review --read "<points à auditer>"`
- **Très gros contexte 1M** (`gemini-with-env` Helium → `dsh` → `codex`, fallback `gemini-3.8-flash` sur 429, bascule directe sur timeout) :
  `dev-delegate --profile huge --read "<tâche>"`
- **Contrôle manuel** : `--tool dsh|codex|gemini`, `--max-lines <N>`, `--timeout <SEC>`, `--no-cache`, `--status`, prompt long via stdin `-`.

## Palier 1B — Routeur symbiotique 6 APIs (`llm-free` v3.4)

Clés lues depuis `~/.gemini/.env` (ne jamais afficher/lire ce fichier). Circuit-breaker anti-429 (`~/.cache/llm-free/cooldown.json`). Timeouts adaptatifs (`20s` fast, `30s` auto/code/reason, `45s` long). Garde **0 \$ extra** active sur OpenRouter (`:free`), Infron (`:free`) et Gemini (allowlist gratuite).

- **Auto-routage intelligent** (`llm-free "<tâche>"`) :
  - `≥ 100k car.` → `long` (`gemini-helium` → `infron:deepseek-v4.1-flash:free` → `openrouter:nemotron-550b:free` → `opencode:deepseek-v4.1-flash` → `opencode:mimo-v2.6-pro` → `opencode:mimo-v2.6-flash`, `max_tokens=4096`)
  - `--diff` ou code détecté → `code` (`infron:deepseek-v4.1-flash:free` → `opencode:deepseek-v4.1-flash` → `opencode:mimo-v2.6-pro` → `gemini-helium` → `openrouter:nemotron-550b:free`, `max_tokens=4096`)
  - `< 350 car.` sans mot-clé complexe → `fast` (`groq:gpt-oss-120b` → `groq:qwen3.8-27b` → `infron:qwen3.8-27b:free` → `opencode:mimo-v2.6-flash`, `max_tokens=1024`)
  - sinon → `auto` (`nvidia:nemotron-3-ultra-550b` → `openrouter:nemotron-550b:free` → `opencode:mimo-v2.6-pro` → `infron:deepseek-v4.1-flash:free` → `opencode:deepseek-v4.1-flash`, `max_tokens=2048`)
- **Raisonnement / audit** (`-t reason`) : `opencode:mimo-v2.6-pro` → `nvidia:nemotron-3-ultra-550b` → `gemini-helium` → `openrouter:nemotron-550b:free` → `opencode:deepseek-v4.1-flash`.
- **Mode symbiotique `--pipeline`** :
  `llm-free --pipeline -t code "<tâche>"`
  → Brouillon rapide gratuit (ex. `infron:deepseek-v4.1-flash:free`) → Audit croisé par une **autre famille** (`opencode:mimo-v2.6-pro` → `nvidia:nemotron-550b` → `gemini-helium`) → **1 seule sortie finale vérifiée**.
- **Mode `--consensus`** : `llm-free --consensus -t reason "<question critique>"` (2 avis séparés en parallèle).
- **Revue de diff** : `llm-free --diff -t code "Revue des risques/bugs"` (ou `--pipeline --diff`).
- **Diagnostic** : `llm-free --status` ou `quota-status` (`--bench` pour tester les 6 APIs en parallèle).

## Quotas & Limites des fournisseurs (`RNK123/ai-config`)

- **OpenCode Go (`opencode-go/*`)** : forfait **10 \$/mois**, quota unifié partagé (**20 % max / fenêtre glissante de 5 h**, **50 % / semaine**).
  - **Eco/Pro (auto)** : `mimo-v2.6-pro` (>1T 1M omni, 1,06s), `deepseek-v4.1-flash` (1M Vision, 1,33s, *peak ×2* Lun–Ven 01–04 & 06–10 UTC), `mimo-v2.6-flash` (1M audio+image+vidéo, 1,66s).
  - **Lourds (manuel uniquement `-p opencode -m ...`)** : `gpt-6-luna`, `gemini-4-argon`, `kimi-k3*`, `grok-4.7`, `qwen3.8-max`, `*-fast`.
  - **Exclus** : `deepseek-v4-pro` (bloqué Europe/US), `glm-5.4` (raisonnement interne gourmand), `muse-ember-1.1` (consomme les petits `max_tokens`).
- **Infron AI** : `:free` uniquement (**0 \$**), **1 000 req/jour au TOTAL** partagés entre tous les modèles Infron.
- **OpenRouter** : crédits 10 \$ → **1 000 RPD / 20 RPM** sur `:free`, **compteur unique partagé** entre tous les `:free` (échecs inclus) ; clé plafonnée à 5 \$ (jamais utilisée par `llm-free`).

## Politique `/swarm` & Échelle de modèles

- **Éviter `Helium (xHigh)`** : escalader vers `Neon` plutôt que de pousser `Helium` en `xHigh`.
- **Coordinateur `/swarm`** : `Neon (High)` (jamais `Carbon`/`Opus`) ; briefs concis sans `fork` inter-phases ; tuer rapidement les workers `Neon` terminés (évite les pics >100K KV cache-miss au réveil) ; ignorer `monitor` sur les swarms < 15 min (sinon `Helium (Low)`).
- **Workers `/swarm`** :
  - `Helium (Low)` *(défaut)* : `monitor`, `bench`, recon/mapping, tri de logs, docs, `HANDOFF.md`, tests/boilerplate/lint.
  - `Helium (Medium)` / `(High)` : bugfixes/features standards, audits Phase 1, `integrator`.
  - `Neon (Low/Medium)` *(≤ 2 par swarm)* : logique cœur complexe, refactors non triviaux, debug subtil, `verifier` / sécu-perf.
  - `Neon (High/xHigh)` : coordinateur ou ≤ 1 worker archi/bug profond.
- **Sous-agents `invoke_subagent`** : `flash_lite` (recon triviale), `flash` (`browser`/scope moyen), `inherit` (1 seul max, jamais en parallèle).

## `HANDOFF.md` & Sécurité Git concurrente

- **`HANDOFF.md`** (< 40 lignes : **Done**, **Current state**, **Next**) : lire avant tout scan, mettre à jour avant `/compact` ou jalon. Arrêt dur / `/compact` vers **150K tokens** (jamais >200K) ou >20 min idle ; **ne jamais changer de modèle >100K** sans compacter.
- **Worktrees concurrents** : vérifier `git status --porcelain` et `.git/index.lock` avant d'éditer. Si modifications inattendues présentes, isoler dans `../<repo>-wt-<slug>` sans toucher à l'arbre principal. Ne pousser (`git push`) que sur demande explicite de l'utilisateur.
- **Machine locale** (16 threads / 15 GiB RAM) : envelopper builds/tests lourds avec `bg-build <cmd>` (`-j6`, `CPUQuota=700%`, `nice 15`, `ionice -c 3`) et benchmarks avec `bench-run <cmd>` (verrou exclusif `flock` partagé `agy-perf.lock`, `nice 10`).

## Plugin `antigravity-quota-guard` (`agy-guard`)

Configuré dans `~/.gemini/config/agy-guard.json` (remplace `compact-reminder`, désactivé dans `hooks.json` pour éviter les doublons ; `quota-safety-guard` reste actif).
- `agy-guard autopsy --days 7` : audit local des `transcript.jsonl` (swaps, cache-hit KV, pics non-cachés).
- `agy-guard audit` / `agy-guard doctor` : détection règles dupliquées, MCP inactifs, santé hooks/config.
- `agy-guard burn` : rythme de consommation sur 5 h glissantes.
- `agy-guard handoff` : génère un `HANDOFF.md` compact (0 token IA) avant `/compact`.
