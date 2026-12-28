# Linux-Monitor API

> 🇬🇧 **English**: [Read the English documentation (README.md)](README.md)

> **API ASP.NET Core (.NET 11) légère, temps réel et durcie pour superviser et administrer des serveurs Linux (REST + WebSockets + SQLite).**

![.NET 11](https://img.shields.io/badge/.NET-11.0-512BD4?logo=dotnet&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)
![Linux](https://img.shields.io/badge/OS-Linux%20(x64%20%7C%20ARM64)-FCC624?logo=linux&logoColor=black)
![Security](https://img.shields.io/badge/Security-PBKDF2%20%2B%20HMAC%20%2B%20Audit-10B981)

**Linux-Monitor-API** collecte les métriques Linux directement depuis `/proc`, `/sys`, `systemd`, `journalctl`, `smartctl`, `ss`, `ufw` et `apt`, conserve l'historique et le journal d'audit dans une base **SQLite** locale sécurisée, envoie les alertes **Discord (Embed)** et héberge directement le panel web **[Linux-Monitor-Dashboard](https://github.com/Tools-Linux/Linux-Monitor-Dashboard)**.

---

## Sommaire

- [Fonctionnalités principales](#fonctionnalités-principales)
- [Compatibilité OS](#compatibilité-os)
- [Installation, Mise à jour & Suppression (`install.sh`)](#installation-mise-à-jour--suppression-installsh)
- [Variables d'environnement & Stockage](#variables-denvironnement--stockage)
- [Sécurité](#sécurité)
- [Référence API (REST & WebSockets)](#référence-api-rest--websockets)
- [Développement & Build](#développement--build)
- [Contribuer](#contribuer)

---

## Fonctionnalités principales

- **Métriques temps réel (REST + WebSockets)** : CPU (global, par cœur, fréquences, topologie, température, RAPL, Steal), RAM & Swap (`/proc/meminfo`), Disques (S.M.A.R.T., analyseur de dossiers, prédiction 30j), Réseau (interfaces, ports `ss`/`/proc/net`, ping, pare-feu UFW), Services `systemd`, Processus, Journaux, Historique des comptes et Bloc-notes serveur (`/api/system/note`).
- **Architecture Multi-Nodes (Master → Nodes Pull Proxy)** : pilotage sécurisé de serveurs distants en **Lecture seule** ou **Accès complet**, liste blanche IP Master, heartbeat 60s et alertes Discord hors ligne / de retour.
- **Base SQLite persistante (`monitor.db`, WAL, `chmod 600`)** : historique sur **31 jours** (`1h`, `24h`, `7d`, `30d`), **Journal d'audit** en lecture seule et gestion des sessions actives.
- **Alertes Discord (Webhook Embed)** : seuils ressources (avec anti-spam disque), commandes sensibles (12 règles + Regex + masquage secrets), rapport quotidien (Daily Digest + fuseau horaire IANA) et **alertes dédiées dans les modules** (System Updates, Speedtest, Backup).
- **Administration sécurisée** : `apt upgrade` en direct, détection `/var/run/reboot-required`, `reboot`/`shutdown` protégés par mot de passe, catalogue de modules Tools-Linux et assistant de premier démarrage verrouillé en `404` après usage.

---

## Compatibilité OS

- **Support complet (100 %)** : Debian 11/12/13, Ubuntu 20.04/22.04/24.04+, Proxmox VE, Raspberry Pi OS (64-bit) — **x86_64** et **ARM64**.
- **Support partiel** : Fedora / Rocky / AlmaLinux / RHEL (`dnf`), Arch Linux, conteneurs Docker/LXC.
- **Processeur** : .NET 11 exige un CPU **x86-64-v2** (SSE4.2, POPCNT) ou ARM64 (sur Proxmox : `x86-64-v2-AES` ou `host`).

---

## Installation, Mise à jour & Suppression (`install.sh`)

Le script `install.sh` installe automatiquement **Linux-Monitor-API** et **Linux-Monitor-Dashboard** depuis la **dernière release GitHub** de chaque dépôt.

```bash
# Menu interactif
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash

# Installation / Mise à jour / Suppression directe
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --update
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --remove
```

### Mode maintenance & Version en SSH

```bash
linux-monitor version
sudo linux-monitor maintenance on
sudo linux-monitor maintenance off
```

---

## Variables d'environnement & Stockage

| Variable | Défaut | Description |
| --- | --- | --- |
| `PORT` | `5000` | Port d'écoute HTTP (`0.0.0.0:$PORT`). |
| `DATA_DIR` | `<app>/data` | Dossier persistant (`chmod 700`) contenant `monitor.db`, `auth.json`, `alerts.json`, `setup.json` (`chmod 600`). |
| `FRONTEND_DIST_PATH` | `<app>/wwwroot` | Chemin vers le dossier `dist/` compilé de `Linux-Monitor-Dashboard`. |
| `CORS_ORIGINS` | `localhost:5173` | Origines cross-origin autorisées (séparées par des virgules). |
| `TRUSTED_PROXIES` | *(vide)* | IP ou réseaux CIDR des reverse proxys situés sur une **autre** machine. |
| `ENABLE_SWAGGER` | `false` (prod) | Mettre à `true` pour activer Swagger UI hors Development. |

---

## Sécurité

- **Authentification obligatoire** : PBKDF2-SHA256 (100 000 itérations), tokens signés HMAC-SHA256, cookie `HttpOnly` + `SameSite=Lax` + `Secure`, anti-brute-force (5 tentatives / 5 min).
- **Révocation instantanée** : `POST /api/auth/sessions/revoke-all` régénère la clé HMAC de 32 octets immédiatement.
- **Zéro injection & anti-ReDoS** : `ProcessStartInfo.ArgumentList` uniquement, SQLite paramétré, timeout Regex `100 ms`, masquage `[REDACTED]` et rejet des symlinks.
- **En-têtes HTTP** : `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.

---

## Référence API (REST & WebSockets)

> **Toutes les routes `/api/*` et `/ws/*`** exigent une session valide (sauf `/api/health`, `GET /api/version`, `/api/auth/status`, `/api/auth/login`, `/api/auth/logout`, `GET /api/setup/status` et `POST /api/setup/unlock`).

| Catégorie | Routes principales |
| --- | --- |
| **Santé & MAJ** | `GET /api/health`, `GET /api/version`, `POST /api/version/update`, `GET /api/version/update-status` |
| **Auth & Setup** | `GET /api/auth/status`, `POST /api/auth/login`, `GET /api/auth/sessions`, `POST /api/auth/sessions/revoke-all`, `POST /api/setup/unlock`, `POST /api/setup/complete` |
| **Métriques & Historique** | `GET /api/dashboard`, `/api/cpu`, `/api/memory`, `/api/disk`, `/api/network`, `/api/gpu`, `/api/history?range=1h\|24h\|7d\|30d`, `/api/disk/folders`, `/api/disk/prediction`, `/api/network/ports`, `/api/network/ping` |
| **Système & Audit** | `GET /api/services`, `POST /api/services/{name}/{start\|stop\|restart}`, `GET /api/processes`, `GET /api/logs`, `GET /api/accounts/{user}/logs`, `GET /api/audit`, `GET/PUT /api/system/note`, `GET/POST /api/system/updates/*`, `POST /api/system/power/{reboot\|shutdown}` |
| **Alertes & Modules** | `GET/PUT /api/alerts/config`, `POST /api/alerts/test`, `POST /api/alerts/digest/send`, `GET /api/modules`, `/api/modules/ssh-monitor/*`, `/api/modules/backup-restore/*`, `/api/modules/system-updates/*`, `/api/modules/docker-monitor/*`, `/api/modules/speedtest/*` |
| **Multi-Node** | `GET/POST/DELETE /api/nodes`, `GET/PUT /api/nodes/agent-config`, `GET /api/nodes/updates-summary` |
| **WebSockets** | `/ws/dashboard`, `/ws/services`, `/ws/logs`, `/ws/accounts/{username}/commands` |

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

---

## Contribuer

Les contributions sont les bienvenues ! Consultez :
- [CONTRIBUTING.md](CONTRIBUTING.md) — Guide de contribution, branche cible (`dev`) et checklist PR
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Code de conduite
- [SECURITY.md](SECURITY.md) — Signalement privé de vulnérabilité
---

## Licence

Copyright © 2026 **Tools-Linux**. Distribué sous licence [MIT](LICENSE).
