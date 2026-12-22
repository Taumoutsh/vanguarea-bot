---
name: "corriger-cve"
description: "Corrige des CVE dans un ou plusieurs dépôts à partir de la liste envoyée par le bot Vanguarea (/fix) : mise à jour des dépendances et images de base, build, tests, nouveau scan Trivy, une pull request par dépôt. Met de côté, en le justifiant, une correction qui abîmerait les données ou casserait l'application. À utiliser dès qu'un message demande de corriger des CVE ou contient une liste « dépôt, puis os / npm / python / go : paquet version »."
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
- Chercher aussi dans les pull requests précédentes les corrections déjà mises de côté : vérifier si la raison tient toujours, et la reprendre ou faire la correction.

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

Version majeure imposée : lire les notes de version et ne la faire que si le changement reste limité, sinon la mettre de côté. Pour une base de données (postgres, mysql…), ne jamais changer de version majeure : la migration des données est à la charge du propriétaire. Toujours la mettre de côté, avec cette migration comme justification.

## Mettre de côté une correction

Une correction peut être laissée de côté si elle risque :
- **d'abîmer les données** : format de stockage ou schéma modifié sans retour possible, données existantes illisibles (chiffrement, hachage, sérialisation), volume que la nouvelle image ne peut plus lire ou écrire (chemin, utilisateur) ;
- **de casser l'application** : fonction utilisée par le code supprimée ou modifiée, version incompatible avec une autre dépendance, l'environnement d'exécution ou les clients existants, quand la réparation dépasse un changement limité.

Avant de mettre de côté :
1. Chercher une version corrigée sans ce risque (même version majeure, correctif rétroporté), ou une autre voie : retirer le paquet s'il ne sert pas, `overrides`, autre image de base.
2. Essayer la mise à jour quand c'est possible sans toucher à de vraies données : build, tests, démarrage avec une copie ou un jeu d'essai. Un simple doute se lève par un essai.

La justification est obligatoire et vérifiable : ce qui casserait, et la preuve (erreur obtenue, test en échec, passage des notes de version avec son lien, fichier et ligne du code concerné). « Version majeure », « risqué » ou « trop long » ne suffisent pas. Sans preuve, faire la correction.

Ensuite :
- Ne retirer que cette correction : les autres CVE du dépôt sont corrigées et livrées normalement.
- Ne pas masquer la CVE (`.trivyignore`, exclusion du scan) : elle doit rester visible.
- Indiquer si l'application est réellement exposée (le code vulnérable est-il utilisé, joignable de l'extérieur ?) et la protection possible en attendant, sans l'appliquer si elle change le comportement de l'application.
- Faille 🔥 : ne la mettre de côté qu'en dernier recours, et l'annoncer en tête de la pull request et du récapitulatif.

## Vérifier

1. Construire l'image et lancer les tests, le lint et la vérification de types du projet. Réparer ce que la mise à jour casse, sans désactiver de test, ou mettre la correction de côté selon les règles ci-dessus.
2. Démarrer l'application si c'est possible et vérifier qu'elle répond. Si elle garde des données, vérifier qu'elle relit celles écrites par l'ancienne version.
3. Scanner l'image construite : `trivy image --ignore-unfixed --severity HIGH,CRITICAL <image>`. Sans Docker : `trivy fs --ignore-unfixed --severity HIGH,CRITICAL .`, qui ne voit pas les paquets système de l'image.
4. Corriger ce qui reste et a un correctif, sauf ce qui est mis de côté.

Ce qui n'a pas pu être vérifié (Docker ou Trivy absent, pas de tests) est écrit tel quel dans la pull request.

## Livrer

Ouvrir la pull request, sans pousser sur la branche principale, sans fusionner ni déployer. Son contenu, en français :
- un tableau paquet, ancienne version, nouvelle version, CVE ;
- les vérifications faites et leur résultat ;
- une section « Mis de côté » s'il y en a : paquet, version actuelle et version corrigée, CVE et sévérité, risque (données ou compatibilité), preuve, exposition réelle, et les étapes pour faire la correction plus tard (sauvegarde, migration, code à adapter) ;
- les autres CVE restantes et pourquoi (pas de correctif publié…) ;
- la commande de redéploiement : `git pull && docker compose build --pull && docker compose up -d`.

Si tout est mis de côté dans un dépôt, ne pas ouvrir de pull request vide : donner ces informations dans le récapitulatif.

Terminer par un récapitulatif d'une ligne par dépôt : lien de la pull request, CVE corrigées, CVE mises de côté avec la raison en quelques mots, CVE restantes ou blocage.
