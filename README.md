# Linux-Monitor API

API ASP.NET Core (.NET 8) de supervision temps réel pour serveurs Linux (REST + WebSockets), servant également le panel web **Linux-Monitor-Dashboard**, les alertes **Discord Webhook (Embed)**, l’authentification par page de connexion et le suivi des versions (`vX.Y.Z`).

---

## Installation, Mise à jour & Suppression (`install.sh`)

Le script `install.sh` installe automatiquement **Linux-Monitor-API** et **Linux-Monitor-Dashboard** en se basant sur les dernières releases GitHub taguées (`vX.Y.Z`).

### Menu interactif (3 options : Installer / Mise à jour / Supprimer)

```bash
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash
```

### Commandes directes (les 3 options)

```bash
# 1. Installer (dernière release latest vX.Y.Z)
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install

# 2. Mettre à jour vers la dernière release vX.Y.Z (conserve /opt/linux-monitor/data)
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --update

# 3. Supprimer complètement Linux-Monitor du serveur
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --remove
```

Option de port personnalisé (défaut `5000`) :

```bash
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install --port 8080
```

---

## Vérifier la version en SSH

Une fois installé :

```bash
linux-monitor version
```

Ou directement avec le binaire `.NET` :

```bash
dotnet /opt/linux-monitor/publish/Linux-Monitor-API.dll --version
```

Exemple de sortie :
```text
Linux-Monitor API       : v1.0.0 (dernière: v1.0.0 — à jour)
Linux-Monitor Dashboard : v1.0.0 (dernière: v1.0.0 — à jour)
```

---

## Endpoints principaux

| Type | Route | Description |
| --- | --- | --- |
| REST | `GET /api/health` | État de santé et version de l’API |
| REST | `GET /api/version?force=true` | Versions installées vs dernières releases GitHub (`vX.Y.Z`) |
| REST | `GET /api/dashboard` | Snapshot complet (CPU, RAM, disques, réseau, processus, services) |
| REST | `GET /api/cpu`, `/api/memory`, `/api/disk`, `/api/network`, `/api/information`, `/api/services`, `/api/processes`, `/api/logs`, `/api/gpu` | Métriques détaillées |
| REST | `GET/PUT /api/alerts/config`, `POST /api/alerts/test` | Configuration et test du Webhook Discord (Embed) |
| REST | `GET /api/auth/status`, `POST /api/auth/login`, `POST /api/auth/logout`, `PUT /api/auth/config` | Gestion de la page de connexion |
| WS | `/ws/dashboard`, `/ws/services`, `/ws/logs` | Flux temps réel WebSocket |
