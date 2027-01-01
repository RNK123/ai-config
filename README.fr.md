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

- **Le bon modèle pour chaque tâche.** Un petit routeur envoie le travail courant vers quelques modèles gratuits ; le modèle principal, lui, coordonne : il planifie, découpe le travail, délègue l'exécution et vérifie ce qui revient. La liste est courte et choisie à la main : un modèle n’y entre que s’il est gratuit et s’il a fait ses preuves sur de vraies demandes. Si l’un échoue, le suivant répond.
- **Moins de texte envoyé au modèle.** Les sorties de commandes sont compressées avant d’atteindre l’assistant, les instructions tiennent en une page, et les connaissances spécialisées ne sont chargées que lorsqu’elles servent.
- **Un rappel, pas une barrière.** Quand un assistant s’apprête à faire lui-même un gros travail de routine, un garde-fou lui rappelle une fois l’option gratuite, puis le laisse choisir. Bloquer plus souvent coûtait plus de quota que ça n’en économisait.
- **La qualité reste le critère.** L’objectif n’est pas le modèle le moins cher partout, mais le moins cher qui fait le travail correctement. Le modèle principal vérifie ce que les autres produisent.

Les mêmes garde-fous protègent aussi la machine : ils refusent de lire les fichiers de clés, les commandes destructrices, et toute modification discrète des garde-fous eux-mêmes.

## Installer

Il faut Git, Python 3.11 ou plus, Node, et les assistants que tu utilises.

```sh
git clone https://github.com/RNK123/ai-config.git && cd ai-config
python3 installer/ai_config.py apply
```

- **Rien n’est écrasé en silence.** Un fichier déjà présent et différent est signalé et laissé tel quel. `ai-config diff` montre l’écart, `ai-config apply --force` prend la version du dépôt. Tes clés et tes autres préférences restent en place.
- **Tout se défait.** `ai-config undo` remet la machine dans l’état d’avant la dernière installation.
- **Les clés restent chez toi.** `free-router status` indique quels services gratuits attendent encore une clé.
- Dans Codex, valide les garde-fous une fois avec `/hooks`.

## Au quotidien

| Commande | Effet |
|---|---|
| `ai-config` | Dit ce qui diffère entre le dépôt et la machine |
| `ai-config apply` | Installe ce qui a changé dans le dépôt |
| `ai-config sync` | Reprend les réglages modifiés sur la machine, les enregistre et les publie (fait chaque jour tout seul) |
| `ai-config undo` | Annule la dernière installation |
| `ai-config check` | Vérifie tout : secrets, fichiers, tests, services |
| `ai-config tools` | Met à jour les petits programmes (fait chaque semaine tout seul) |
| `free-router status` | Montre ce que font les modèles gratuits |

Avant chaque publication, le dépôt est fouillé à la recherche de clés et de données personnelles.

## Ce qu’il y a dedans

- `ai-config.toml` — la liste de tout ce qui est installé, et où
- `instructions/` — une partie commune, puis quelques lignes par assistant
- `router/` — le routeur ; `router/router.toml` contient toute sa politique
- `guards/` — les garde-fous
- `settings/`, `skills/`, `opencode-plugins/`, `dashboard/` — les réglages et extensions des assistants
- `bin/`, `systemd/`, `installer/` — les commandes, les tâches régulières et l’installation

Assistants concernés : Antigravity, Claude Code, Codex, Grok Build (Cursor), OpenCode, T3 Code et dsh.

Setup personnel, réglé pour ma façon de travailler — mais si vos quotas fondent trop vite, les idées sont réutilisables telles quelles.
