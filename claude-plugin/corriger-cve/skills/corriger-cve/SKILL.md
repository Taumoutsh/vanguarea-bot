---
name: "corriger-cve"
description: "Corrige des CVE dans un ou plusieurs dépôts à partir de la liste envoyée par le bot Vanguarea (/fix) : mise à jour des dépendances et images de base, build, tests, nouveau scan Trivy, une pull request par dépôt. À utiliser dès qu'un message demande de corriger des CVE ou contient une liste « dépôt, puis os / npm / python / go : paquet version »."
---

# Corriger les CVE signalées par Vanguarea

## Lire la liste

```
🔥 proprietaire/depot
os: libexpat 2.9.0, openssl 3.5.4 +6
npm: express 4.20.0, qs 6.5.3
compose: postgres:16.2 → 16.15 (docker-compose.yml)
[api] python: flask 2.3.2
```

- Chaque version est la **version minimale corrigée**. `+6` : six autres paquets non listés, à retrouver avec Trivy.
- 🔥 : faille activement exploitée. Traiter ces dépôts et ces paquets en premier.
- `[api]` : sous-dossier du dépôt. Sans crochets : racine.
- `os` : paquets système de l'image. `base-npm` : npm livré avec l'image Node, pas une dépendance du projet. `go-version` : version de Go qui compile. `outil` : binaire tiers copié dans l'image. `compose` : tag d'une image tierce.

La liste vient d'un scan : c'est un point de départ. Le scan refait sur le dépôt fait foi.

## Organisation

- Un dépôt = une branche = une pull request. Les dépôts sont indépendants : s'il y en a plusieurs et que des sous-agents sont disponibles, en lancer un par dépôt.
- Dépôt inaccessible : le noter et passer au suivant.
- Avant de commencer, chercher une pull request ouverte qui corrige déjà ces CVE, et la compléter au lieu d'en ouvrir une seconde.

## Corriger

Rester dans la même version majeure quand un correctif y existe, et ne rien changer sans rapport avec les CVE.

| Type | Correction |
|---|---|
| `os`, `base-npm` | Monter l'image du `FROM` (dernier correctif de la même version). À défaut `apk upgrade --no-cache` ou `apt-get upgrade` dans le Dockerfile. Si npm ne sert pas à l'exécution, le retirer de l'image finale. |
| `npm` | Dépendance directe : `npm install paquet@^version`. Indirecte : mettre à jour le parent, sinon `overrides` (`resolutions` avec Yarn, `pnpm.overrides` avec pnpm). |
| `python` | Modifier `requirements.txt` ou `pyproject.toml` et régénérer le verrou (Poetry, uv, pip-tools). |
| `go` | `go get module@vX.Y.Z` puis `go mod tidy`. |
| `go-version` | Monter l'image `golang:` et la directive `go` / `toolchain`. |
| `outil` | Installer une version plus récente de l'outil, sans toucher à ses dépendances. |
| `compose` | Changer le tag dans le fichier indiqué, et dans `.env.example` s'il y est défini. |

Ne jamais modifier un fichier de verrouillage à la main. Si le Dockerfile contient un garde-fou `MIN_…_VERSION`, le monter aussi, dans le compose et `.env.example` également. Conserver le durcissement existant (utilisateur non root, `read_only`, `cap_drop`…).

Version majeure imposée : lire les notes de version et ne la faire que si le changement reste limité. Pour une base de données (postgres, mysql…), ne jamais changer de version majeure : la migration des données est à la charge du propriétaire. Le signaler.

## Vérifier

1. Construire l'image et lancer les tests, le lint et la vérification de types du projet. Réparer ce que la mise à jour casse, sans désactiver de test.
2. Démarrer l'application si c'est possible et vérifier qu'elle répond.
3. Scanner l'image construite : `trivy image --ignore-unfixed --severity HIGH,CRITICAL <image>`. Sans Docker : `trivy fs --ignore-unfixed --severity HIGH,CRITICAL .`, qui ne voit pas les paquets système de l'image.
4. Corriger ce qui reste et a un correctif.

Ce qui n'a pas pu être vérifié (Docker ou Trivy absent, pas de tests) est écrit tel quel dans la pull request.

## Livrer

Ouvrir la pull request, sans pousser sur la branche principale, sans fusionner ni déployer. Son contenu, en français :
- un tableau paquet, ancienne version, nouvelle version, CVE ;
- les vérifications faites et leur résultat ;
- les CVE restantes et pourquoi ;
- la commande de redéploiement : `git pull && docker compose build --pull && docker compose up -d`.

Terminer par un récapitulatif d'une ligne par dépôt : lien de la pull request, CVE corrigées, CVE restantes ou blocage.
