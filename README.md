# Linux-Monitor API

> **API ASP.NET Core (.NET 11) légère, temps réel et durcie pour superviser et administrer des serveurs Linux (REST + WebSockets + SQLite).**

![.NET 11](https://img.shields.io/badge/.NET-11.0-512BD4?logo=dotnet&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)
![Linux](https://img.shields.io/badge/OS-Linux%20(x64%20%7C%20ARM64)-FCC624?logo=linux&logoColor=black)
![Security](https://img.shields.io/badge/Security-PBKDF2%20%2B%20HMAC%20%2B%20Audit-10B981)

**Linux-Monitor-API** collecte les métriques Linux directement depuis `/proc`, `/sys`, `systemd`, `journalctl`, `smartctl`, `ss` et `apt`, conserve l'historique et le journal d'audit dans une base **SQLite** locale sécurisée, envoie les alertes **Discord (Embed)** et héberge directement le panel web **[Linux-Monitor-Dashboard](https://github.com/Tools-Linux/Linux-Monitor-Dashboard)**.

---

## Sommaire

- [Fonctionnalités principales](#fonctionnalités-principales)
- [Compatibilité OS](#compatibilité-os)
- [Installation, Mise à jour & Suppression (`install.sh`)](#installation-mise-à-jour--suppression-installsh)
- [Variables d'environnement & Stockage](#variables-denvironnement--stockage)
- [Sécurité](#sécurité)
- [Référence API (REST & WebSockets)](#référence-api-rest--websockets)
- [Développement & Build](#développement--build)

---

## Fonctionnalités principales

- **Métriques temps réel (REST + WebSockets)** :
  - **CPU** : charge globale & par cœur, fréquences moy./max, governor, topologie (sockets, cœurs physiques/logiques), cache L2/L3, virtualisation (`VT-x` / `AMD-V`), température, puissance RAPL (W), Load Average et répartition **User / System / I/O Wait / Steal**.
  - **Mémoire RAM & Swap** : `/proc/meminfo` complet (Utilisée, Disponible, Page Cache, Buffers, Slab, Shmem, Dirty, Active/Inactive, `vm.swappiness`, HugePages).
  - **Disques** : partitions montées, I/O lecture/écriture, santé **S.M.A.R.T.** (%) avec indicateur de fiabilité, **analyseur des plus gros dossiers** et **prédiction de saturation** par régression linéaire sur 30 jours SQLite.
  - **Réseau** : interfaces, débits Rx/Tx, passerelle par défaut (`/proc/net/route`), **ports en écoute** (`ss -tulpnH` + repli natif `/proc/net` + mapping `/proc/[pid]/fd`) et **test Ping** sécurisé (ICMP + repli TCP).
  - **Système** : services `systemd` (lecture & contrôle), processus actifs, journaux `journalctl`/syslog et historique des commandes par compte Linux (`bash`, `zsh`, `fish`, `sudo`).
- **Base SQLite persistante (`monitor.db`, WAL, `chmod 600`)** :
  - Historique des métriques sur **31 jours** (`1h`, `24h`, `7d`, `30d` avec agrégation SQL).
  - **Journal d'audit** immuable en lecture seule côté API.
  - Table `panel_sessions` pour le suivi et la révocation individuelle ou globale des sessions.
- **Alertes Discord (Webhook Embed)** :
  - Alertes seuils ressources (CPU, RAM, Disque, Température, services en échec) avec cooldown.
  - Notification Discord lorsqu'une nouvelle version de l'API ou du Dashboard est détectée.
  - **Surveillance des commandes sensibles** en arrière-plan (12 règles intégrées + règles personnalisées + masquage des secrets + protection anti-ReDoS).
  - **Rapport quotidien (Daily Digest)** planifiable avec sélection du **fuseau horaire IANA** (`Europe/Paris`, `America/Toronto`, `UTC`, etc.) + déclenchement manuel.
- **Administration sécurisée** :
  - Détection et exécution de **`apt upgrade`** en direct.
  - **Pare-feu UFW** : état, règles (ajout, modification, suppression) et activation. Un changement qui couperait SSH ou le panel est refusé tant qu'il n'est pas confirmé.
  - Détection `/var/run/reboot-required` et actions **`reboot` / `shutdown`** (protégées par mot de passe admin + confirmation + audit + embed Discord).
  - **Gestionnaire de modules Tools-Linux** (`SSH-Monitor` et `Linux-Monitor-Backup` : installation, mise à jour, configuration et suppression ; sauvegardes planifiées et restauration).
  - **Assistant de premier démarrage** (`/api/setup/*`) protégé par un code d'installation, strictement à usage unique, puis désactivé définitivement en `404`.
  - Suivi des versions GitHub (`vX.Y.Z`) + mise à jour web en 1 clic (`SelfUpdateService`).

---

## Compatibilité OS

- **Support complet (100 %)** : Debian 11/12/13, Ubuntu 20.04/22.04/24.04+, Proxmox VE, Raspberry Pi OS (64-bit) — architectures **x86_64** et **ARM64**.
- **Support partiel** : Fedora / Rocky / AlmaLinux / RHEL (`dnf`), Arch Linux, conteneurs Docker/LXC (sans `systemd` ni `apt`, les replis natifs `/proc` prennent le relais). Les distributions sans gestionnaire `apt` ou `dnf` doivent fournir `git`, `curl`, `jq`, Node.js 18+ et le SDK .NET 11.
- **Processeur** : .NET 11 exige un CPU **x86-64-v2** (SSE4.2, POPCNT) ou ARM64. Sur une VM Proxmox, choisissez le type de CPU `x86-64-v2-AES` ou `host` : `kvm64` ne convient pas.
- **Versions prises en charge par Microsoft pour .NET 11** : Debian 13, Ubuntu 22.04/24.04/26.04. Debian 11/12 et Ubuntu 20.04 restent utilisables techniquement, sans support officiel de Microsoft.

---

## Installation, Mise à jour & Suppression (`install.sh`)

Le script `install.sh` installe automatiquement **Linux-Monitor-API** et **Linux-Monitor-Dashboard** depuis la dernière release de chaque dépôt GitHub. Les deux versions sont résolues indépendamment. L'option `--beta` sélectionne les pré-releases GitHub et une barre de progression indique les principales étapes.

### Menu interactif

```bash
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash
```

Le menu propose l'installation ou la mise à jour en version stable ou bêta, ainsi que la suppression. Les mises à jour affichent une progression, activent temporairement la page de maintenance et restaurent l'état précédent même si la commande échoue.

### Commandes directes

```bash
# Installer depuis les dernières releases stables
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install

# Installer les dernières pré-releases bêta
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install --beta

# Mettre à jour en stable (conserve /opt/linux-monitor/data)
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --update

# Mettre à jour en bêta
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --update --beta

# Supprimer complètement Linux-Monitor du serveur
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --remove
```

Option de port personnalisé (défaut `5000`) :

```bash
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install --port 8080
```

### Première connexion

Le panel reste bloqué tant qu'aucun mot de passe n'existe. À la fin de l'installation, le script affiche un **code d'installation** : le panel le demande à la première ouverture, puis lance l'assistant. Pour le réafficher :

```bash
sudo cat /opt/linux-monitor/data/setup-code
```

### Mot de passe oublié

```bash
sudo rm /opt/linux-monitor/data/auth.json
sudo linux-monitor restart
```

Le panel demande alors un nouveau code d'installation et un nouveau mot de passe. Les autres réglages sont conservés.

### Vérifier la version en SSH

```bash
linux-monitor version
# ou directement :
dotnet /opt/linux-monitor/publish/Linux-Monitor-API.dll --version
```

### Mode maintenance en SSH

```bash
sudo linux-monitor maintenance on
sudo linux-monitor maintenance off
```

Le mode maintenance affiche la page embarquée dans le Dashboard, renvoie `503` aux autres routes et notifie Discord lorsque le webhook est configuré. Les mises à jour lancées par SSH ou depuis le panel activent automatiquement la maintenance pendant le déploiement.

---

## Variables d'environnement & Stockage

| Variable | Défaut | Description |
| --- | --- | --- |
| `PORT` | `5000` | Port d'écoute HTTP (`0.0.0.0:$PORT`). |
| `DATA_DIR` | `<app>/data` | Dossier persistant (`chmod 700`) contenant `monitor.db`, `auth.json`, `alerts.json` et `setup.json` (tous en `chmod 600`). |
| `FRONTEND_DIST_PATH` | `<app>/wwwroot` | Chemin vers le dossier `dist/` compilé de `Linux-Monitor-Dashboard` (servi avec `Cache-Control: no-cache` sur `index.html`). |
| `CORS_ORIGINS` | `localhost:5173` | Origines cross-origin autorisées (séparées par des virgules). Inutile en déploiement même-origine. |
| `TRUSTED_PROXIES` | *(vide)* | IP ou réseaux CIDR des reverse proxys installés sur une **autre** machine (séparés par des virgules). Un proxy sur le même serveur est déjà accepté. |
| `ENABLE_SWAGGER` | `false` (prod) | Mettre à `true` pour activer Swagger UI hors environnement Development. |

Pour ajouter une variable sans la perdre à la prochaine mise à jour, lancez `sudo systemctl edit linux-monitor`, ajoutez par exemple les lignes ci-dessous, puis `sudo linux-monitor restart` :

```ini
[Service]
Environment=TRUSTED_PROXIES=192.168.1.10
```

---

## Sécurité

- **Authentification obligatoire** : PBKDF2-SHA256 (100 000 itérations), tokens signés HMAC-SHA256, cookie `HttpOnly` + `SameSite=Lax` + `Secure` sous HTTPS/reverse-proxy (`ForwardedHeaders`), anti-brute-force (5 tentatives / 5 min par IP). Si `auth.json` est illisible, l'accès est bloqué.
- **Reverse proxy** : l'IP du client n'est lue dans `X-Forwarded-For` que si la requête vient du serveur lui-même ou d'un proxy déclaré dans `TRUSTED_PROXIES`. Le proxy doit ajouter cet en-tête (nginx : `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`), sinon l'anti-brute-force peut être contourné.
- **Révocation instantanée** : `POST /api/auth/sessions/revoke-all` régénère une nouvelle clé HMAC de 32 octets aléatoires et invalide instantanément tous les tokens actifs.
- **Verrouillage du setup** : l'assistant exige le code d'installation, lisible uniquement sur le serveur par root. Une fois le mot de passe créé, `POST /api/setup/*` retourne `404 Not Found` (aucun endpoint de reset exposé).
- **Zéro shell injection / SQL injection** : utilisation exclusive de `ProcessStartInfo.ArgumentList`, requêtes SQLite paramétrées, validation stricte des noms de services, chemins dossiers, cibles `ping` (avec rate-limit par IP) et fuseaux horaires.
- **Anti-ReDoS & masquage secrets** : validation des Regex utilisateur + timeout strict `100 ms`, masquage automatique des mots de passe/tokens/webhooks avant audit et Discord, rejet des symlinks lors de la lecture des historiques shell.
- **En-têtes HTTP** : `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.

---

## Référence API (REST & WebSockets)

> **Toutes les routes `/api/*` et `/ws/*`** exigent une session valide (sauf `/api/health`, `GET /api/version`, `/api/auth/status`, `/api/auth/login`, `/api/auth/logout`, `GET /api/setup/status` et `POST /api/setup/unlock`). Tant qu'aucun mot de passe n'existe, elles répondent `403`.

### Santé, Versions & Mise à jour web
| Méthode | Route | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Statut de santé et versions API / Dashboard |
| `GET` | `/api/version?force=true` | Comparaison versions installées vs dernières releases GitHub (`vX.Y.Z`) |
| `GET` | `/api/version/update-status` | Statut et logs de la mise à jour web |
| `POST` | `/api/version/update` | Lance la mise à jour web vers la dernière release |

### Authentification, Sessions & Setup initial
| Méthode | Route | Description |
| --- | --- | --- |
| `GET` | `/api/auth/status` | État de l'authentification et de la session courante |
| `POST` | `/api/auth/login` / `/logout` | Connexion / Déconnexion |
| `PUT` | `/api/auth/config` | Modifie les identifiants (la connexion ne peut pas être désactivée) |
| `GET` | `/api/auth/sessions` | Liste les sessions actives (appareil, IP, dates, `isCurrent`) |
| `DELETE` | `/api/auth/sessions/{sid}` | Révoque une session précise |
| `POST` | `/api/auth/sessions/revoke-all` | Régénère le secret HMAC et déconnecte toutes les sessions (`keepCurrent` optionnel) |
| `GET` | `/api/setup/status` | Indique si l'instance est déjà configurée |
| `POST` | `/api/setup/unlock` | Vérifie le code d'installation et ouvre l'assistant |
| `POST` | `/api/setup/complete`, `/test-webhook` | Configuration initiale (retourne `404` définitivement une fois configuré) |

### Métriques, Historique SQLite, Disques & Réseau
| Méthode | Route | Description |
| --- | --- | --- |
| `GET` | `/api/dashboard` | Snapshot complet (CPU, RAM, disques, réseau, processus, services, infos) |
| `GET` | `/api/cpu`, `/api/memory`, `/api/disk`, `/api/network`, `/api/information`, `/api/gpu` | Métriques détaillées par ressource |
| `GET` | `/api/history?range=1h\|24h\|7d\|30d` | Historique SQLite agrégé + statistiques (moyennes/pics) |
| `GET` | `/api/disk/folders?path=/&limit=15` | Analyseur des dossiers les plus volumineux |
| `GET` | `/api/disk/prediction` | Prédiction de saturation disque (régression linéaire 30j) |
| `GET` | `/api/network/ports` | Ports TCP/UDP en écoute + processus & PID (`ss` ou `/proc/net`) |
| `GET` | `/api/network/gateway` | Passerelle réseau par défaut (`/proc/net/route`) |
| `GET` | `/api/network/ping?target=1.1.1.1` | Mesure de latence ping sécurisée (`gateway` ou hôte/IP validé) |

### Services, Processus, Journaux, Comptes & Audit
| Méthode | Route | Description |
| --- | --- | --- |
| `GET` | `/api/services` | Liste et statut des unités `systemd` |
| `POST` | `/api/services/{name}/{start\|stop\|restart}` | Contrôle d'un service `systemd` (audité). Refuse ceux qui éteignent, redémarrent ou mettent en veille la machine |
| `GET` | `/api/processes?limit=60` | Top des processus actifs |
| `GET` | `/api/logs?count=120` | Journaux système unifiés |
| `GET` | `/api/accounts` | Comptes Linux (`/etc/passwd`) |
| `GET` | `/api/accounts/{username}/logs?count=200` | Commandes exécutées par un compte (`bash`/`zsh`/`fish`/`sudo`) |
| `GET` | `/api/audit?category=&severity=&search=&limit=200` | Journal d'audit en lecture seule + statistiques 24h |

### Alertes Discord, Mises à jour `apt`, Alimentation & Modules
| Méthode | Route | Description |
| --- | --- | --- |
| `GET` / `PUT` | `/api/alerts/config` | Configuration Discord, seuils, commandes sensibles et Daily Digest (avec fuseau horaire) |
| `POST` | `/api/alerts/test` | Envoie un embed Discord de test |
| `POST` | `/api/alerts/digest/send` | Envoie immédiatement le rapport quotidien Discord |
| `POST` | `/api/alerts/sensitive-test` | Teste une commande contre les règles actives + aperçu masqué |
| `GET` | `/api/system/updates?refresh=false` | Liste des paquets `apt` et correctifs de sécurité en attente |
| `GET` / `POST` | `/api/system/updates/status` · `/upgrade` | Statut live et lancement sécurisé de `apt upgrade` (auth obligatoire) |
| `GET` | `/api/system/power/status` | Détection `/var/run/reboot-required` et paquets responsables |
| `POST` | `/api/system/power/reboot` · `/shutdown` | Redémarrage / Extinction (auth + mot de passe + confirmation `REBOOT`/`SHUTDOWN`) |
| `GET` | `/api/modules`, `/api/modules/ssh-monitor`, `/api/modules/backup-restore` | Catalogue Tools-Linux et détails SSH-Monitor / sauvegardes |
| `GET` | `/api/modules/backup-restore/export/{backupId}` | Téléchargement authentifié d'une archive de sauvegarde |
| `POST` / `PUT` | `/api/modules/backup-restore/{install,update,uninstall,backup,restore,config}` | Gestion des sauvegardes, activation du minuteur automatique et restauration |
| `POST` / `PUT` / `DELETE` | `/api/modules/ssh-monitor/*` | Install, update, uninstall, service control, config & whitelist IP |

### Pare-feu UFW
| Méthode | Route | Description |
| --- | --- | --- |
| `GET` | `/api/firewall` | État d'UFW, politiques par défaut et règles (lisibles aussi quand UFW est inactif) |
| `POST` | `/api/firewall/rules` | Ajoute une règle entrante (`action`, `port`, `protocol`, `source`, `comment`, `first`) |
| `PUT` / `DELETE` | `/api/firewall/rules/{id}` | Modifie ou supprime une règle. `409` si elle n'existe plus |
| `POST` | `/api/firewall/enable` · `/disable` | Active ou désactive UFW |

Si le changement risque de couper SSH ou le panel, l'API répond `409` avec `lockout: true`. Renvoyez la requête avec `acceptLockout: true` pour confirmer. Chaque changement est audité (catégorie `firewall`).

### Flux temps réel WebSockets
| Route | Description |
| --- | --- |
| `/ws/dashboard` | Diffusion temps réel des métriques système |
| `/ws/services` | Statut temps réel des services `systemd` |
| `/ws/logs` | Flux continu des journaux système |
| `/ws/accounts/{username}/commands` | Flux des commandes exécutées par un compte utilisateur |

---

## Développement & Build

```bash
# Restaurer et lancer en développement
dotnet run --project Linux-Monitor-API/Linux-Monitor-API.csproj

# Compiler en Release
dotnet build Linux-Monitor-API/Linux-Monitor-API.csproj -c Release

# Publier pour déploiement
dotnet publish Linux-Monitor-API/Linux-Monitor-API.csproj -c Release -o ./publish
```
