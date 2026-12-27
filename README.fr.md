# ai-config

[English](README.md) · **Français**

**Coder avec l’IA en consommant beaucoup moins de quota, sans baisser la qualité.**

Les assistants IA facturent chaque demande en quota, et la plupart des demandes n’ont pas besoin du modèle le plus cher : chercher dans le code, résumer un fichier, lancer des tests, corriger une erreur simple… Ce dépôt contient mon environnement de code IA réglé pour ne dépenser le quota que là où il compte vraiment.

## Comment ça économise le quota

- **Le bon modèle pour chaque tâche.** Un routeur envoie le travail courant vers des modèles gratuits ou peu coûteux, et ne réserve les modèles puissants qu’aux problèmes qui le méritent. Des benchmarks réguliers vérifient que les modèles gratuits choisis sont rapides et fiables — un modèle gratuit qui échoue et qu’il faut relancer ne fait rien économiser.
- **Moins de texte envoyé au modèle.** Les sorties de commandes verbeuses sont compressées avant d’atteindre l’assistant, les instructions sont courtes, et les connaissances spécialisées ne sont chargées que lorsqu’elles servent. Moins de contexte = moins de quota par demande.
- **Moins d’appels gâchés.** Des garde-fous vérifient le travail avant les appels coûteux, empêchent les sous-agents de partir sur des modèles trop chers pour leur tâche, et surveillent la consommation pour ne pas brûler le quota d’une journée en une heure.
- **La qualité reste le critère.** L’objectif n’est pas d’utiliser le modèle le moins cher partout, mais le moins cher qui fait le travail correctement. Quand une tâche est difficile, elle va au modèle capable de la réussir du premier coup.

## Ce qu’il y a dedans

- `free-router/` — le routeur qui choisit le modèle, avec ses benchmarks
- `antigravity/`, `opencode/`, `dsh/` — les assistants, leurs instructions et leurs garde-fous
- `rtk/` — la compression des sorties de commandes
- `scripts/`, `bin/`, `systemd/` — installation, sauvegarde et vérification de l’ensemble

## Et aussi

Tout l’environnement est versionné dans Git : je peux le réinstaller sur une autre machine en une commande (`python3 scripts/apply-config.py`), le sauvegarder avec `ai-config-sync`, et revenir en arrière si un réglage dégrade les résultats. La sauvegarde est vérifiée avant envoi pour ne rien publier de personnel.

Setup personnel, réglé pour ma façon de travailler — mais si vos quotas fondent trop vite, les idées sont réutilisables telles quelles.
