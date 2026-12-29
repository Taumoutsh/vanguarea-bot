# Vanguarea Bot 🛡

Bot Telegram qui surveille un VPS (OS, conteneurs Docker, CVE, attaques) et vous envoie des alertes et un rapport quotidien.

## Fonctionnalités

| Domaine | Ce qui est surveillé | Alerte automatique |
|---|---|---|
| **OS** | CPU, RAM, swap, charge, disques et inodes, uptime, services systemd en échec, redémarrage requis, mises à jour (apt/dnf) dont sécurité, processus zombies, comptes UID 0 suspects | ✅ (seuils configurables) |
| **Docker** | État de chaque conteneur, healthcheck, redémarrages, OOM kill, CPU/RAM | ✅ arrêt anormal, *unhealthy*, boucle de redémarrage, OOM |
| **CVE** | Paquets de l'hôte et images Docker en cours d'exécution, via [Trivy](https://trivy.dev), toutes les 6 h ; failles activement exploitées repérées grâce au catalogue [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | ✅ immédiate pour une faille exploitée (avec arrêt optionnel du conteneur) ; nouvelles CVE depuis la veille dans le rapport quotidien |
| **SSH** | Échecs d'authentification par IP, brute force distribué, échecs `sudo` ; pour chaque connexion réussie, un message court : utilisateur et clé utilisée (commentaire de la clé dans `authorized_keys`, donc l'appareil) ; le pays de l'IP sert à détecter une connexion depuis un **pays jamais vu** (pays, ville et opérateur restent affichés dans les alertes de brute force) | ✅ (critique pour un pays jamais vu, avertissement pour une clé inconnue ou un mot de passe) ; bouton « Ne plus notifier pour cette clé » sous chaque connexion par clé — une clé acceptée n'est plus notifiée, sauf depuis un pays jamais vu |
| **DDoS / flood** | SYN flood (connexions `SYN_RECV` + SYN cookies du noyau), trop de connexions depuis une IP, débit / paquets entrants anormaux | ✅ |
| **Web** | Logs d'accès nginx/Apache/Caddy/Traefik : flood HTTP par IP, scans de vulnérabilités (`/.env`, `wp-login.php`, `../`, Log4Shell, injections SQL…) | ✅ (si `ACCESS_LOGS` est renseigné) |
| **Intégrité** | `/etc/passwd`, `shadow`, `sudoers`, `authorized_keys`, `sshd_config`, cron, `ld.so.preload`… | ✅ toute modification, création de compte, ajout de clé SSH |
| **Ports** | Nouveaux ports ouverts sur l'extérieur (backdoor, service exposé par erreur) | ✅ |
| **fail2ban** | IP bannies par jail | dans `/security` et le rapport |

Les alertes « durables » (disque plein, conteneur arrêté…) sont répétées au plus une fois par heure (`ALERT_COOLDOWN`) et un message **✅ Résolu** est envoyé quand le problème disparaît.

### Commandes Telegram

| Commande | Description |
|---|---|
| `/status` | État de l'OS |
| `/docker` | Conteneurs (état, santé, CPU, RAM) |
| `/security` | Résumé sécurité depuis le dernier rapport (SSH, fail2ban, web) |
| `/network` | Trafic, connexions, top IP connectées |
| `/ports` | Ports en écoute et processus associés |
| `/updates` | Mises à jour disponibles (sécurité en premier) |
| `/cleanup` | Espace disque récupérable et commandes de nettoyage |
| `/cve` | Lance un scan complet des CVE maintenant |
| `/fix [projet]` | Prompt à copier pour un ou plusieurs agents IA qui corrigent les CVE dans les dépôts |
| `/report` | Rapport complet |
| `/keys` | Clés SSH acceptées (leurs connexions ne sont plus notifiées) ; bouton pour en retirer une |
| `/access` | Validation des connexions SSH : état, autorisations et blocages en cours |
| `/mute 60` / `/unmute` | Couper les alertes pendant une maintenance |

## Installation

### 1. Créer le bot Telegram

1. Sur Telegram, écrivez à **@BotFather** → `/newbot` → récupérez le **token**.
2. Récupérez votre **chat ID** : écrivez à **@userinfobot**, ou lancez le bot puis envoyez-lui `/start` (il répond avec votre ID même si vous n'êtes pas encore autorisé).

### 2. Déploiement avec Docker (recommandé)

```bash
git clone https://github.com/taumoutsh/vanguarea-bot.git /opt/vanguarea-bot
cd /opt/vanguarea-bot
cp .env.example .env
nano .env                 # TELEGRAM_BOT_TOKEN et TELEGRAM_CHAT_IDS au minimum
docker compose up -d --build
docker compose logs -f
```

Le conteneur a besoin d'un accès étendu à l'hôte pour le surveiller (voir `docker-compose.yml`) :
- `/` monté **en lecture seule** sur `/host` : logs, paquets, fichiers sensibles. Les commandes de l'hôte (`apt`, `systemctl`, `journalctl`, `fail2ban-client`) sont exécutées via `chroot /host`.
- `pid: host` et `network_mode: host` : processus, connexions et trafic réels de l'hôte.
- le socket Docker : état des conteneurs et scan des images.

> ⚠️ L'accès au socket Docker équivaut à un accès root sur la machine. Ne donnez le token du bot à personne et limitez `TELEGRAM_CHAT_IDS` à vos propres comptes. Le bot est **en lecture seule** : il ne propose aucune commande qui modifie le serveur. Avec la validation SSH, ces mêmes comptes décident aussi qui peut se connecter.

Le premier scan CVE télécharge la base Trivy (~1 Go de cache dans `./data/trivy-cache`).

### 3. Alternative : installation directe sur l'hôte (systemd)

```bash
sudo git clone https://github.com/taumoutsh/vanguarea-bot.git /opt/vanguarea-bot
cd /opt/vanguarea-bot
sudo python3 -m venv .venv && sudo .venv/bin/pip install -r requirements.txt
sudo cp .env.example .env && sudo nano .env
# Installer Trivy : https://trivy.dev/latest/getting-started/installation/
sudo cp deploy/vanguarea-bot.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now vanguarea-bot
```

Le service doit tourner en **root** (lecture de `auth.log`, `/etc/shadow`, socket Docker…).

## Configuration

Toutes les options sont dans [`.env.example`](.env.example) avec leurs valeurs par défaut. Les plus utiles :

- `CVE_SEVERITIES=CRITICAL` (ou `CRITICAL,HIGH`) et `CVE_IGNORE_UNFIXED=true` pour ne remonter que ce que vous pouvez corriger.
- `ACCESS_LOGS=/var/log/nginx/access.log` pour activer la détection d'attaques web. Pour un reverse proxy en conteneur, activez ses logs d'accès dans un fichier monté sur l'hôte (Traefik : `accesslog.filePath`, format texte ou JSON).
- `SSH_TRUSTED_IPS` pour ne pas être notifié de vos propres connexions SSH.
- `DOCKER_IGNORE` pour les conteneurs ponctuels.

## Failles activement exploitées

Les scans tournent toutes les `CVE_SCAN_INTERVAL` heures (6 par défaut) **sans envoyer de message**. Le rapport quotidien indique les CVE apparues et corrigées **depuis le rapport précédent** (pas depuis le scan précédent).

Chaque CVE est comparée au catalogue [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) des failles exploitées par des attaquants (téléchargé au plus toutes les 12 h, copie locale en cas d'échec). Une telle CVE est signalée 🔥 et déclenche une alerte immédiate, quelle que soit sa sévérité.

Avec `AUTO_STOP_EXPLOITED=true`, le bot **arrête uniquement les conteneurs dont l'image contient une CVE exploitée** — pas ceux qui n'ont « que » des CVE critiques — et envoie la commande pour les relancer. Les conteneurs listés dans `AUTO_STOP_EXCLUDE` (nom, service ou projet compose : le bot lui-même, un reverse proxy…) ne sont jamais arrêtés. Un conteneur relancé à la main n'est pas ré-arrêté pour les mêmes CVE, seulement si une nouvelle faille exploitée apparaît. Pour les failles du serveur lui-même, seule une alerte est envoyée.

## Corriger les CVE

`/fix` envoie un **prompt à copier** (appui long sur le message) pour un ou plusieurs agents IA ayant accès à vos dépôts. Il est volontairement réduit aux données, quelques lignes par dépôt (`npm: express 4.20.0, qs 6.5.3 +4`), pour faire tenir tous les projets dans un message ; quand il y en a beaucoup, moins de paquets sont cités et l'agent complète avec Trivy. Les failles activement exploitées 🔥 sont toujours citées.

Les consignes (comment corriger, tester, ouvrir la pull request) sont dans le skill Claude [`corriger-cve`](claude-plugin/corriger-cve), à installer une fois. L'agent peut mettre de côté une correction qui abîmerait les données ou casserait l'application, à condition de le prouver dans la pull request. Le prompt en rappelle l'essentiel pour un agent qui n'a pas le skill.

Le dépôt est lu dans le `.git` du dossier du projet compose (identifiants de l'URL retirés).

Ce qui n'est dans aucun dépôt git (paquets du serveur, conteneurs isolés, nouvelle image publiée sous le même tag) garde des commandes à lancer. Le bot lui-même ne modifie jamais votre code :

- **Serveur** : la commande `apt`/`dnf`/`apk` qui met à jour uniquement les paquets vulnérables, et un rappel de redémarrer si le noyau est concerné.
- **Image construite par vos projets** (docker compose) : il retrouve le projet et son dossier grâce aux labels compose, puis indique :
  - les paquets système à corriger : reconstruction avec `--pull`, ou version du `FROM` à monter ;
  - les dépendances à mettre à jour : `npm install pkg@^x.y.z` (ou `overrides` pour les dépendances indirectes), lignes `requirements.txt`, `go get`, version de Go pour la stdlib ;
  - les commandes `git commit`/`git push` et `docker compose build`/`up -d` du service concerné.
- **Image tierce** (postgres, nginx…) : le bot interroge son registre public (Docker Hub, ghcr.io, quay.io…) :
  - tag versionné (`2.11.3`, `16.4-alpine`) : version supérieure de même forme, en distinguant la même version majeure d'une nouvelle majeure, avec la commande `sed` qui modifie le tag dans le docker-compose.yml puis `pull` + `up -d` ;
  - tag mobile (`latest`, `16`) : nouvelle image publiée sous ce tag (digest différent) → `pull` + `up -d` ;
  - sinon : « aucune version plus récente publiée », rien à faire pour l'instant.
  Le rapport quotidien liste les images vulnérables pour lesquelles une version plus récente existe.

La version proposée est la plus petite version corrigée dans la même version majeure, pour limiter les risques de régression.

À chaque scan, le bot vérifie aussi que la version corrigée est **réellement disponible** :
- **paquets du serveur** : `apt-cache policy` (comparaison avec `dpkg --compare-versions`) indique si le correctif est dans vos dépôts. Sinon il est signalé ⏳ et retiré de la commande `apt` (la distribution ne l'a pas encore publié, ou il est réservé à Ubuntu Pro / ESM) ;
- **dépendances npm, PyPI, Go** : le registre (registry.npmjs.org, pypi.org, proxy.golang.org) indique la dernière version publiée (« dernière : x.y.z ») et si la version corrigée existe ; une version non publiée est retirée des commandes.

Le rapport quotidien résume les correctifs installables maintenant et ceux encore en attente.

## Valider les connexions SSH depuis Telegram (facultatif)

Après une clé ou un mot de passe corrects, le serveur attend votre accord dans Telegram : **Autoriser**, **Autoriser 8 h pour cette IP** ou **Refuser** (la même IP est alors refusée sans nouveau message pendant 10 min). Sans réponse après 60 s, ou si le bot ou Telegram est injoignable, la connexion est **refusée**. Une mauvaise clé ou un mauvais mot de passe n'envoie aucun message.

Rien n'est actif tant que ces étapes ne sont pas faites, bot démarré :

1. Créez une clé de secours à part, à conserver hors de vos appareils habituels : `ssh-keygen -t ed25519 -f secours`.
2. `sudo python3 deploy/vanguarea_2fa.py setup` puis collez la clé **publique** (`secours.pub`). Le script crée l'utilisateur `secours`, sans mot de passe ni terminal : sa clé ne sait que désactiver la validation.
3. Testez-la : `ssh -i secours secours@<serveur>`.
4. `sudo vanguarea-2fa on`, puis connectez-vous depuis une **autre** session et répondez `oui`. Sans confirmation en 5 min, ou si la session est coupée, tout revient en arrière.

`sudo vanguarea-2fa status`, `off` et `uninstall` affichent l'état, désactivent, ou retirent tout. `sudo vanguarea-2fa key` remplace la clé de secours (à tester ensuite, comme la première). **Bloqué dehors ?** Connectez-vous avec la clé de secours : la validation est désactivée et vous retrouvez votre accès habituel. Le bot le signale jusqu'à la réactivation. En dernier recours, la console web de l'hébergeur ne passe pas par SSH.

Le script ajoute un bloc en tête de `/etc/pam.d/sshd` (phase `account`) ; il demande `UsePAM yes` et `LoginGraceTime` d'au moins 100 s (120 par défaut). Installé hors Docker, donnez-lui le socket : `setup /var/lib/vanguarea-bot/ssh-2fa.sock`. Après une mise à jour du bot, relancez `setup` pour mettre à jour le script de l'hôte.

Limites : seules les **nouvelles connexions SSH** sont concernées (pas la console, ni un accès par Docker) ; l'autorisation de 8 h vaut pour toute personne ayant votre clé derrière la même IP, à éviter sur un réseau partagé ou mobile ; pendant un redémarrage du bot, une connexion patiente 20 s puis est refusée ; les connexions automatiques (CI, sauvegardes) sont bloquées.

## Libérer de l'espace disque

`/cleanup` (également rappelé dans l'alerte « disque plein » et dans le rapport quotidien au-delà de 1 Go) liste ce qui peut être supprimé, avec la commande correspondante. Le bot ne supprime rien lui-même.

- **Sans risque** : anciennes versions de VS Code Server / CLI, Cursor, backends JetBrains (GoLand, IntelliJ…) et caches d'anciennes versions, anciennes versions d'extensions (la version la plus récente et celles en cours d'utilisation sont toujours conservées), caches Go / npm / pip / Yarn, images Docker inutilisées, cache de build Docker, cache apt, paquets apt orphelins, anciennes révisions snap, journaux systemd au-delà de 200 Mo.
- **À vérifier** (jamais inclus dans la commande « tout en une fois ») : conteneurs arrêtés, volumes Docker non utilisés (ils contiennent des données !), logs de conteneurs volumineux, anciens logs archivés.

## Ce que le bot peut et ne peut pas détecter

- **SSH brute force, scans web, nouveaux ports, modifications de comptes/clés** : détection fiable, c'est là que le bot apporte le plus.
- **DDoS** : le bot détecte un SYN flood, un flood de connexions depuis quelques IP, ou un pic de trafic sur l'interface. En revanche, un DDoS volumétrique sature votre lien **avant** d'atteindre le serveur : seule la protection de votre hébergeur (anti-DDoS OVH, Hetzner, Cloudflare…) peut l'absorber. Ajustez `RX_MBPS_THRESHOLD` à ~50-70 % du débit de votre offre.
- **Recommandé en complément** : `fail2ban` (bannissement automatique, le bot affiche son état), un pare-feu (`ufw`) et `unattended-upgrades` pour les mises à jour de sécurité. Le bot lit les listes de paquets de l'hôte : si `apt update` n'est jamais lancé (ce que fait `unattended-upgrades` ou le timer `apt-daily`), les mises à jour ne seront pas vues.

## Développement

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest
```

Structure :

```
vanguarea_bot/
├── bot.py            # commandes Telegram + tâches planifiées
├── config.py         # variables d'environnement
├── state.py          # persistance, anti-spam des alertes
├── logtail.py        # lecture incrémentale des logs
├── ssh_gate.py       # validation des connexions SSH (script de l'hôte : deploy/vanguarea_2fa.py)
└── checks/
    ├── system.py     # OS, ressources, mises à jour
    ├── docker_check.py
    ├── cve.py        # Trivy
    ├── ssh.py        # auth.log / journald, fail2ban
    ├── network.py    # SYN flood, connexions, trafic, ports
    ├── web.py        # logs d'accès HTTP
    └── integrity.py  # fichiers sensibles
```
