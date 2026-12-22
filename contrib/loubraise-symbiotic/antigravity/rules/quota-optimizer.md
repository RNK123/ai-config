# Symbiose & Optimisation Quota (Zéro gaspillage, 0 baisse de qualité)

Chaque outil a son rôle et compense les autres. Escalade sur ambiguïté/risque ; vérifie toujours le résultat final.

## Routage symbiotique

- **0 — Direct** (0 outil) : résoluble sans fichier ni commande.
- **1A — CLIs** *(0 quota AGY, `dev-delegate` v2.1)* : `dsh` (`scan|edit`) rapide · `codex` (`review`) revues · `gemini-with-env` (`huge`) 1M ctx. `--verify` après `--write`.
- **1B — 6 APIs** *(0 quota AGY, **0 \$ extra**, `llm-free` v3.4)* : Groq (0,2s trivial) · Infron DeepSeek (0,8s code, 1 000 RPD commun) · NVIDIA/OR Nemotron 550B (0,6s, OR 1 000 RPD `:free` commun) · **OpenCode Go Eco/Pro** (`mimo-v2.6-pro` / `deepseek-v4.1-flash` / `mimo-v2.6-flash` ; ne pas auto-lancer les Go lourds `gpt-6-luna`/`gemini-4-argon`/`kimi-k3*`/`grok-4.7`/`*-fast`) · Gemini Helium (1M). `--pipeline` (brouillon → audit croisé → 1 sortie) ou `--consensus` si critique.
- **2 — Sous-agent AGY** (`browser`/MCP/search) : `flash_lite` trivial · `flash` défaut · `inherit` complexe (jamais 2 `inherit` en parallèle).
- **3 — Web live** (`browser` `flash`) : Perplexity Pro (jamais de contournement login/CAPTCHA).
- **4 — Principal AGY / `/swarm`** : éviter `Helium (xHigh)` (escalader vers `Neon`). `/swarm` : `Helium (Low)` par défaut, `≤ 2` `Neon`, pas de `fork` inter-phases, tuer les `Neon` finis vite.

*Détails/protocoles : skill `quota-routing`.*

## Contexte, Ressources & Discipline

- **Contexte/`HANDOFF.md`** : lire `<projet>/HANDOFF.md` avant scan ; tenir à jour (< 40 lignes). Compacter/stop à **~150K** (jamais >200K) ou >20 min idle ; **ne jamais changer de modèle >100K** sans compacter.
- **Ressources & Code** : paralléliser les outils, lectures ciblées (`rg -n` + tranches), sorties plafonnées (`head/tail`, `--max-lines`). Envelopper builds/tests lourds avec `bg-build` (`-j6`, `ionice` idle) et benchmarks avec `bench-run` (verrou `flock`, sérialisés). Fichiers < ~800 lignes.
- **Git & Bugfix** : `git status --porcelain` avant édition (worktree isolé si diff concurrent ; push sur demande uniquement). Bugfix : repro → cause racine → bugs frères → tests complets.
- Réponses sobres ; terminer par `~<N> tokens (est.)`.
