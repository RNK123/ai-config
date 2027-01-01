<p align="center">
  <img src="assets/logo.svg" alt="ai-config logo" width="112" height="112">
</p>

<h1 align="center">ai-config</h1>

<p align="center">
  <a href="README.md">English</a> · <strong>Français</strong>
</p>

**Coder avec l’IA en consommant beaucoup moins de quota, sans baisser la qualité.**

Les assistants IA facturent chaque demande en quota, et la plupart des demandes n’ont pas besoin du modèle le plus cher : chercher dans le code, résumer un fichier, lancer des tests, corriger une erreur simple… Ce dépôt contient mon environnement de code IA réglé pour ne dépenser le quota que là où il compte vraiment.

## Comment ça économise le quota

- **Le bon modèle pour chaque tâche.** Un routeur envoie le travail courant vers des modèles gratuits ou peu coûteux, et ne réserve les modèles puissants qu’aux problèmes qui le méritent. Des benchmarks réguliers vérifient que les modèles gratuits choisis sont rapides et fiables — un modèle gratuit qui échoue et qu’il faut relancer ne fait rien économiser.
- **Moins de texte envoyé au modèle.** Les sorties de commandes verbeuses sont compressées avant d’atteindre l’assistant, les instructions sont courtes, et les connaissances spécialisées ne sont chargées que lorsqu’elles servent. Moins de contexte = moins de quota par demande.
- **Moins d’appels gâchés.** Des garde-fous vérifient le travail avant les appels coûteux, empêchent les sous-agents de partir sur des modèles trop chers pour leur tâche, et surveillent la consommation pour ne pas brûler le quota d’une journée en une heure.
- **La qualité reste le critère.** L’objectif n’est pas d’utiliser le modèle le moins cher partout, mais le moins cher qui fait le travail correctement. Quand une tâche est difficile, elle va au modèle capable de la réussir du premier coup.

## Comment ça se passe, une fois installé

1. **Tu installes** avec `python3 scripts/apply-config.py` (ou de façon ciblée avec `--only claude-code`, `--only codex` ou `--only grok-build` ; le CLI et l’application Desktop sont configurés ensemble). Le script regarde d’abord les configurations déjà présentes sur ta machine : si des accès API ou préférences y sont déjà configurés, il les réutilise et les préserve tels quels, sans les écraser. Dans Codex, valide les hooks une première fois via `/hooks`.
2. **Tu complètes si tu veux.** S’il manque des accès, le résumé d’installation indique lesquels. Tu peux alors ajouter tes propres clés, notamment pour des fournisseurs gratuits — c’est toi qui choisis lesquels brancher.
3. **Les assistants délèguent.** Une fois en place, les tâches qui n’ont pas besoin du modèle principal sont réparties entre plusieurs fournisseurs gratuits et leurs modèles gratuits, selon leur disponibilité et leur fiabilité du moment. Le modèle principal garde le pilotage et les problèmes difficiles, pendant que le travail courant est fait ailleurs, sans consommer son quota.

## Ce qu’il y a dedans

- `free-router/` — le routeur qui choisit le modèle, avec ses benchmarks
- `antigravity/`, `claude-code/`, `codex/`, `t3-code/`, `opencode/`, `dsh/`, `grok-build/` — les assistants (CLI & GUI), leurs instructions et leurs garde-fous
- `shared/hooks-lib/` — noyau partagé des garde-fous pour Claude Code et Codex
- `rtk/` — la compression des sorties de commandes
- `scripts/`, `bin/`, `systemd/` — installation, sauvegarde et vérification de l’ensemble

## Et aussi

Tout l’environnement est versionné dans Git : je peux le réinstaller sur une autre machine en une commande (`python3 scripts/apply-config.py`), le sauvegarder avec `ai-config-sync`, et revenir en arrière si un réglage dégrade les résultats. La sauvegarde est vérifiée avant envoi pour ne rien publier de personnel.

Setup personnel, réglé pour ma façon de travailler — mais si vos quotas fondent trop vite, les idées sont réutilisables telles quelles.
