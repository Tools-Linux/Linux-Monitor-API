# Linux-Monitor API

> 🇫🇷 **Français** : [Lire la documentation en français (README.fr.md)](README.fr.md)

> **Lightweight, real-time, hardened ASP.NET Core (.NET 11) API to monitor and administer Linux servers (REST + WebSockets + SQLite).**

![.NET 11](https://img.shields.io/badge/.NET-11.0-512BD4?logo=dotnet&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)
![Linux](https://img.shields.io/badge/OS-Linux%20(x64%20%7C%20ARM64)-FCC624?logo=linux&logoColor=black)
![Security](https://img.shields.io/badge/Security-PBKDF2%20%2B%20HMAC%20%2B%20Audit-10B981)

**Linux-Monitor-API** collects Linux metrics directly from `/proc`, `/sys`, `systemd`, `journalctl`, `smartctl`, `ss`, `ufw`, and `apt`, stores history and audit logs in a hardened local **SQLite** database, sends **Discord (Embed)** alerts, and directly serves the **[Linux-Monitor-Dashboard](https://github.com/Tools-Linux/Linux-Monitor-Dashboard)** web panel.

---

## Table of Contents

- [Core Features](#core-features)
- [OS Compatibility](#os-compatibility)
- [Install, Update & Remove (`install.sh`)](#install-update--remove-installsh)
- [Environment Variables & Storage](#environment-variables--storage)
- [Security](#security)
- [API Reference (REST & WebSockets)](#api-reference-rest--websockets)
- [Development & Build](#development--build)
- [Contributing](#contributing)

---

## Core Features

- **Real-Time Metrics (REST + WebSockets)**:
  - **CPU**: global & per-core load, avg/max frequencies, governor, topology (sockets, physical/logical cores), L2/L3 cache, virtualization (`VT-x` / `AMD-V`), temperature, RAPL power (W), Load Average, and **User / System / I/O Wait / Steal** breakdown.
  - **RAM & Swap**: full `/proc/meminfo` (Used, Available, Page Cache, Buffers, Slab, Shmem, Dirty, Active/Inactive, `vm.swappiness`, HugePages).
  - **Disks**: physical disks & mounted partitions, read/write I/O, **S.M.A.R.T.** health (%) with reliability indicator, **largest folders analyzer**, and **30-day linear regression saturation prediction**.
  - **Network & Firewall**: interfaces, Rx/Tx throughput, default gateway (`/proc/net/route`), **listening ports** (`ss -tulpnH` + native `/proc/net` fallback), secure **Ping test** (ICMP + TCP fallback), and **UFW firewall** management.
  - **System**: `systemd` services (read & control), active processes, `journalctl`/syslog logs, per-account shell command history (`bash`, `zsh`, `fish`, `sudo`), and per-server notepad (`/api/system/note`).
- **Multi-Node Architecture (Master → Nodes Pull Proxy)**:
  - Pilot remote Linux-Monitor instances with **Read-Only** or **Full Access** modes, IP allowlisting, anti-chaining proxy protection, 60s heartbeat monitoring, and offline/recovery Discord alerts.
- **Persistent SQLite Database (`monitor.db`, WAL, `chmod 600`)**:
  - **31-day** metric history (`1h`, `24h`, `7d`, `30d` with SQL aggregation).
  - Immutable **read-only Audit Log** exposed via API.
  - `panel_sessions` table for per-session tracking and instant revocation.
- **Discord Alerts (Webhook Embeds)**:
  - Resource thresholds (CPU, RAM, Disk — single alert until recovery, Temperature, failed services) & new release notifications.
  - **Sensitive command monitoring** (12 built-in rules + custom Regex + secret redaction + anti-ReDoS).
  - **Daily Digest** scheduled in your chosen **IANA timezone** (`Europe/Paris`, `America/Toronto`, `UTC`, etc.) + manual send.
  - **Module alerts**: dedicated Discord notifications for **System Updates**, **Speedtest**, and **Backup** (with optional per-module webhook URL).
- **Hardened Administration**:
  - Live **`apt upgrade`** detection & execution.
  - `/var/run/reboot-required` detection & password-protected **`reboot` / `shutdown`** actions.
  - **Tools-Linux Module Manager** (`Linux-monitor-SSH`, `Linux-Monitor-Backup`, `Linux-Monitor-System-Updates`, `Linux-Monitor-Docker`, `Linux-Monitor-Speedtest`).
  - One-time **Setup Wizard** (`/api/setup/*`) protected by root-only setup code, permanently returning `404` after completion.

---

## OS Compatibility

- **Full support (100%)**: Debian 11/12/13, Ubuntu 20.04/22.04/24.04+, Proxmox VE, Raspberry Pi OS (64-bit) — **x86_64** and **ARM64**.
- **Partial support**: Fedora / Rocky / AlmaLinux / RHEL (`dnf`), Arch Linux, Docker/LXC containers (native `/proc` fallbacks when `systemd`/`apt` are absent).
- **CPU requirement**: .NET 11 requires **x86-64-v2** (SSE4.2, POPCNT) or ARM64. On Proxmox VMs, select CPU type `x86-64-v2-AES` or `host` (`kvm64` is not supported).

---

## Install, Update & Remove (`install.sh`)

`install.sh` installs **Linux-Monitor-API** and **Linux-Monitor-Dashboard** from the **latest GitHub Release** of each repository.

### Interactive Menu

```bash
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash
```

### Direct Commands

```bash
# Install latest GitHub releases
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --install

# Update to latest GitHub releases (preserves /opt/linux-monitor/data)
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --update

# Remove Linux-Monitor
curl -fsSL https://raw.githubusercontent.com/Tools-Linux/Linux-Monitor-API/main/install.sh | sudo bash -s -- --remove
```

### Maintenance Mode & Version via SSH

```bash
linux-monitor version
sudo linux-monitor maintenance on
sudo linux-monitor maintenance off
```

---

## Environment Variables & Storage

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `5000` | HTTP listen port (`0.0.0.0:$PORT`). |
| `DATA_DIR` | `<app>/data` | Persistent directory (`chmod 700`) storing `monitor.db`, `auth.json`, `alerts.json`, `setup.json` (`chmod 600`). |
| `FRONTEND_DIST_PATH` | `<app>/wwwroot` | Path to compiled `Linux-Monitor-Dashboard` `dist/` folder. |
| `CORS_ORIGINS` | `localhost:5173` | Allowed cross-origin URLs (comma-separated). Not needed for same-origin deployments. |
| `TRUSTED_PROXIES` | *(empty)* | IPs or CIDR ranges of reverse proxies running on **another** machine. |
| `ENABLE_SWAGGER` | `false` (prod) | Set to `true` to enable Swagger UI outside Development. |

---

## Security

- **Mandatory auth**: PBKDF2-SHA256 (100,000 iterations), HMAC-SHA256 signed `HttpOnly` + `SameSite=Lax` + `Secure` cookies, anti-brute-force lockout (5 attempts / 5 min per IP).
- **Instant revocation**: `POST /api/auth/sessions/revoke-all` rotates the 32-byte HMAC secret immediately.
- **Zero shell / SQL injection**: `ProcessStartInfo.ArgumentList` only, parameterized SQLite queries, strict validation of service names, paths, ping targets, and timezones.
- **Anti-ReDoS & secret redaction**: `100 ms` Regex timeout, automatic `[REDACTED]` masking, symlink rejection.
- **Security headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.

---

## API Reference (REST & WebSockets)

> **All `/api/*` and `/ws/*` routes** require a valid session (except `/api/health`, `GET /api/version`, `/api/auth/status`, `/api/auth/login`, `/api/auth/logout`, `GET /api/setup/status`, and `POST /api/setup/unlock`).

| Group | Key Endpoints |
| --- | --- |
| **Health & Updates** | `GET /api/health`, `GET /api/version`, `POST /api/version/update`, `GET /api/version/update-status` |
| **Auth & Setup** | `GET /api/auth/status`, `POST /api/auth/login`, `GET /api/auth/sessions`, `POST /api/auth/sessions/revoke-all`, `POST /api/setup/unlock`, `POST /api/setup/complete` |
| **Metrics & History** | `GET /api/dashboard`, `/api/cpu`, `/api/memory`, `/api/disk`, `/api/network`, `/api/gpu`, `/api/history?range=1h\|24h\|7d\|30d`, `/api/disk/folders`, `/api/disk/prediction`, `/api/network/ports`, `/api/network/ping` |
| **System & Audit** | `GET /api/services`, `POST /api/services/{name}/{start\|stop\|restart}`, `GET /api/processes`, `GET /api/logs`, `GET /api/accounts/{user}/logs`, `GET /api/audit`, `GET/PUT /api/system/note`, `GET/POST /api/system/updates/*`, `POST /api/system/power/{reboot\|shutdown}` |
| **Alerts & Modules** | `GET/PUT /api/alerts/config`, `POST /api/alerts/test`, `POST /api/alerts/digest/send`, `GET /api/modules`, `/api/modules/ssh-monitor/*`, `/api/modules/backup-restore/*`, `/api/modules/system-updates/*`, `/api/modules/docker-monitor/*`, `/api/modules/speedtest/*` |
| **Multi-Node** | `GET/POST/DELETE /api/nodes`, `GET/PUT /api/nodes/agent-config`, `GET /api/nodes/updates-summary` |
| **WebSockets** | `/ws/dashboard`, `/ws/services`, `/ws/logs`, `/ws/accounts/{username}/commands` |

---

## Development & Build

```bash
# Restore and run in development
dotnet run --project Linux-Monitor-API/Linux-Monitor-API.csproj

# Build Release
dotnet build Linux-Monitor-API/Linux-Monitor-API.csproj -c Release

# Publish for deployment
dotnet publish Linux-Monitor-API/Linux-Monitor-API.csproj -c Release -o ./publish
```

---

## Contributing

Contributions are welcome! Please read:
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, branch conventions (`dev`), and Pull Request checklist
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting
---

## License

Copyright © 2026 **Tools-Linux**. Licensed under the [MIT License](LICENSE).
