using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Alerts;

namespace Linux_Monitor_API.Services.Modules;

public class ModulesService
{
    private const string SshMonitorId = "ssh-monitor";
    private const string SshMonitorRepo = "Tools-Linux/SSH-Monitor";
    private const string SshMonitorRepoUrl = "https://github.com/Tools-Linux/SSH-Monitor";
    private const string SshMonitorServiceName = "ssh-monitor";
    private const string SshMonitorInstallDir = "/opt/ssh-monitor";
    private const string SshMonitorSourceDir = "/opt/ssh-monitor-src";
    private const string SshMonitorBinaryPath = "/opt/ssh-monitor/SSHMonitor";
    private const string SshMonitorConfigPath = "/opt/ssh-monitor/config.json";
    private const string SshMonitorVersionPath = "/opt/ssh-monitor/version.txt";
    private const string SshMonitorCliPath = "/usr/local/bin/sshmonitor";
    private const string SshMonitorServiceFile = "/etc/systemd/system/ssh-monitor.service";
    private const string SshMonitorFallbackLog = "/opt/ssh-monitor/ssh-monitor.log";
    private const string SshMonitorFallbackPid = "/opt/ssh-monitor/ssh-monitor.pid";

    private static readonly Regex SemverRegex = new(@"(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);
    private static readonly Regex SafeGitRefRegex = new(@"^[a-zA-Z0-9._/-]+$", RegexOptions.Compiled);

    // Git ne doit jamais attendre un login interactif
    private static readonly Dictionary<string, string> GitEnv = new()
    {
        ["GIT_TERMINAL_PROMPT"] = "0",
    };

    private readonly HttpClient _http;
    private readonly string _taskLogPath;
    private readonly object _taskLock = new();

    private bool _busy;
    private string? _busyAction;
    private string _lastTaskState = "idle";
    private string _lastTaskMessage = "";

    private readonly SemaphoreSlim _releaseLock = new(1, 1);
    private (string? Tag, string Url, DateTimeOffset CheckedAt)? _latestCache;

    public ModulesService()
    {
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        _http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        _taskLogPath = Path.Combine(dataDir, "module-ssh-monitor.log");
    }

    public async Task<List<ModuleSummary>> GetModulesAsync(bool forceRefresh = false)
    {
        var ssh = await GetSshMonitorSummaryAsync(forceRefresh);
        return [ssh];
    }

    public async Task<ModuleSummary> GetSshMonitorSummaryAsync(bool forceRefresh = false)
    {
        var installed = File.Exists(SshMonitorBinaryPath) || File.Exists(SshMonitorConfigPath);
        var installedVersion = installed ? ReadInstalledVersion() : null;
        var serviceStatus = installed ? GetServiceStatus() : "not-installed";
        var running = serviceStatus == "active";

        var latest = await FetchLatestReleaseAsync(forceRefresh);
        var updateAvailable = installed &&
                              !string.IsNullOrWhiteSpace(latest.Tag) &&
                              !string.IsNullOrWhiteSpace(installedVersion) &&
                              IsNewerVersion(latest.Tag, installedVersion);

        bool busy;
        string? busyAction;
        string lastState;
        string lastMsg;
        lock (_taskLock)
        {
            busy = _busy;
            busyAction = _busyAction;
            lastState = _lastTaskState;
            lastMsg = _lastTaskMessage;
        }

        return new ModuleSummary
        {
            Id = SshMonitorId,
            Name = "SSH Monitor",
            Description = "Surveille les connexions SSH en temps réel, vérifie les IP contre une whitelist et envoie instantanément une alerte Discord en cas de connexion non autorisée.",
            Category = "Sécurité",
            Repo = SshMonitorRepo,
            RepoUrl = SshMonitorRepoUrl,
            Installed = installed,
            Running = running,
            ServiceStatus = serviceStatus,
            InstalledVersion = installedVersion,
            LatestVersion = latest.Tag,
            UpdateAvailable = updateAvailable,
            ReleaseUrl = latest.Url,
            Busy = busy,
            BusyAction = busyAction,
            LastTaskState = lastState,
            LastTaskMessage = lastMsg,
            LastTaskLog = ReadTaskLogTail()
        };
    }

    public async Task<SshMonitorDetails> GetSshMonitorDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSshMonitorSummaryAsync(forceRefresh);
        var config = summary.Installed ? ReadConfig() : new SshMonitorConfig();
        var users = GetConnectedSshUsers();
        var logs = summary.Installed ? ReadRecentLogs(40) : [];

        var recentAlerts = logs.Count(l => l.Contains("[ALERT]", StringComparison.OrdinalIgnoreCase));
        var webhookConfigured = DiscordAlertService.IsValidDiscordWebhookUrl(config.WebhookUrl);

        return new SshMonitorDetails
        {
            Summary = summary,
            Config = config,
            Stats = new SshMonitorStats
            {
                WhitelistCount = config.Whitelist.Count,
                ActiveSessionsCount = users.Count,
                RecentAlertsCount = recentAlerts,
                WebhookConfigured = webhookConfigured
            },
            ConnectedUsers = users,
            RecentLogs = logs
        };
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool isUpdate)
    {
        var actionName = isUpdate ? "update" : "install";
        lock (_taskLock)
        {
            if (_busy)
                return (false, $"Une opération ({_busyAction}) est déjà en cours sur SSH-Monitor.");

            _busy = true;
            _busyAction = actionName;
            _lastTaskState = "running";
            _lastTaskMessage = isUpdate
                ? "Mise à jour de SSH-Monitor vers la dernière version en cours..."
                : "Installation de SSH-Monitor en cours...";
        }

        try
        {
            File.WriteAllText(_taskLogPath,
                $"[{DateTimeOffset.UtcNow:O}] Démarrage de {(isUpdate ? "la mise à jour" : "l'installation")} de SSH-Monitor...\n");
        }
        catch { }

        _ = Task.Run(async () =>
        {
            try
            {
                await RunInstallOrUpdatePipelineAsync(isUpdate);
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                FinishTask("failed", $"Échec : {ex.Message}");
            }
        });

        return (true, isUpdate
            ? "Mise à jour de SSH-Monitor lancée en arrière-plan."
            : "Installation de SSH-Monitor lancée en arrière-plan.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        lock (_taskLock)
        {
            if (_busy)
                return (false, $"Une opération ({_busyAction}) est déjà en cours sur SSH-Monitor.");

            _busy = true;
            _busyAction = "uninstall";
            _lastTaskState = "running";
            _lastTaskMessage = "Suppression de SSH-Monitor en cours...";
        }

        try
        {
            File.WriteAllText(_taskLogPath, $"[{DateTimeOffset.UtcNow:O}] Suppression de SSH-Monitor...\n");
        }
        catch { }

        _ = Task.Run(async () =>
        {
            try
            {
                await StopServiceInternalAsync();

                if (IsSystemdActive())
                {
                    await RunLoggedAsync("systemctl", ["disable", SshMonitorServiceName], ignoreError: true);
                    if (File.Exists(SshMonitorServiceFile))
                        File.Delete(SshMonitorServiceFile);
                    await RunLoggedAsync("systemctl", ["daemon-reload"], ignoreError: true);
                }

                if (File.Exists(SshMonitorCliPath))
                    File.Delete(SshMonitorCliPath);

                if (Directory.Exists(SshMonitorInstallDir))
                    Directory.Delete(SshMonitorInstallDir, recursive: true);

                if (Directory.Exists(SshMonitorSourceDir))
                    Directory.Delete(SshMonitorSourceDir, recursive: true);

                AppendLog("[OK] SSH-Monitor a été complètement supprimé.");
                FinishTask("succeeded", "SSH-Monitor a été supprimé du serveur.");
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                FinishTask("failed", $"Erreur lors de la suppression : {ex.Message}");
            }
        });

        return (true, "Suppression de SSH-Monitor lancée.");
    }

    public async Task<(bool Ok, string Message)> ControlServiceAsync(string action)
    {
        var normalized = action.Trim().ToLowerInvariant();
        if (normalized is not ("start" or "stop" or "restart"))
            return (false, "Action invalide (start, stop ou restart).");

        if (!File.Exists(SshMonitorBinaryPath))
            return (false, "SSH-Monitor n'est pas installé.");

        if (IsSystemdActive())
        {
            var (code, _, stderr) = await RunCaptureAsync("systemctl", [normalized, SshMonitorServiceName]);
            if (code == 0)
                return (true, $"Service ssh-monitor : action '{normalized}' exécutée.");
            return (false, string.IsNullOrWhiteSpace(stderr) ? $"Échec systemctl (code {code})." : stderr.Trim());
        }

        // Non-systemd container fallback
        if (normalized == "stop")
        {
            await StopFallbackProcessAsync();
            return (true, "SSH-Monitor arrêté.");
        }

        if (normalized == "restart")
            await StopFallbackProcessAsync();

        var started = StartFallbackProcess();
        return started
            ? (true, $"SSH-Monitor {(normalized == "restart" ? "redémarré" : "démarré")}.")
            : (false, "Impossible de démarrer le processus SSHMonitor.");
    }

    public (bool Ok, string Message, SshMonitorConfig Config) UpdateConfig(SshMonitorConfigUpdateRequest req)
    {
        if (!Directory.Exists(SshMonitorInstallDir))
            return (false, "SSH-Monitor n'est pas installé.", new SshMonitorConfig());

        var current = ReadConfig();
        var nextWebhook = req.WebhookUrl != null ? req.WebhookUrl.Trim() : current.WebhookUrl;

        if (!string.IsNullOrWhiteSpace(nextWebhook) &&
            !string.Equals(nextWebhook, "YOUR_WEBHOOK_URL", StringComparison.Ordinal) &&
            !DiscordAlertService.IsValidDiscordWebhookUrl(nextWebhook))
        {
            return (false, "URL de webhook Discord invalide (attendu : https://discord.com/api/webhooks/...).", current);
        }

        var nextWhitelist = current.Whitelist;
        if (req.Whitelist != null)
        {
            var cleaned = new List<string>();
            foreach (var rawIp in req.Whitelist)
            {
                var ip = rawIp.Trim();
                if (string.IsNullOrEmpty(ip)) continue;
                if (!IsValidIp(ip))
                    return (false, $"Adresse IP invalide dans la whitelist : {ip}", current);
                if (!cleaned.Contains(ip, StringComparer.OrdinalIgnoreCase))
                    cleaned.Add(ip);
            }
            nextWhitelist = cleaned;
        }

        var updated = new SshMonitorConfig
        {
            WebhookUrl = nextWebhook,
            Whitelist = nextWhitelist
        };

        SaveConfig(updated);
        return (true, "Configuration de SSH-Monitor enregistrée (rechargement automatique actif).", updated);
    }

    public (bool Ok, string Message, SshMonitorConfig Config) AddWhitelistIp(string ipRaw)
    {
        if (!Directory.Exists(SshMonitorInstallDir))
            return (false, "SSH-Monitor n'est pas installé.", new SshMonitorConfig());

        var ip = (ipRaw ?? "").Trim();
        if (!IsValidIp(ip))
            return (false, "Adresse IP invalide (IPv4 ou IPv6 attendue).", ReadConfig());

        var cfg = ReadConfig();
        if (cfg.Whitelist.Contains(ip, StringComparer.OrdinalIgnoreCase))
            return (false, $"L'adresse {ip} est déjà dans la whitelist.", cfg);

        cfg.Whitelist.Add(ip);
        SaveConfig(cfg);
        return (true, $"Adresse {ip} ajoutée à la whitelist.", cfg);
    }

    public (bool Ok, string Message, SshMonitorConfig Config) RemoveWhitelistIp(string ipRaw)
    {
        if (!Directory.Exists(SshMonitorInstallDir))
            return (false, "SSH-Monitor n'est pas installé.", new SshMonitorConfig());

        var ip = (ipRaw ?? "").Trim();
        var cfg = ReadConfig();
        var removed = cfg.Whitelist.RemoveAll(x => string.Equals(x, ip, StringComparison.OrdinalIgnoreCase));
        if (removed == 0)
            return (false, $"L'adresse {ip} n'est pas présente dans la whitelist.", cfg);

        SaveConfig(cfg);
        return (true, $"Adresse {ip} retirée de la whitelist.", cfg);
    }

    private async Task RunInstallOrUpdatePipelineAsync(bool isUpdate)
    {
        // 1. Dépendances
        var hasGit = await CommandExistsAsync("git");
        var hasMake = await CommandExistsAsync("make");
        var hasCmake = await CommandExistsAsync("cmake");
        var hasGpp = await CommandExistsAsync("g++");
        var hasPkgConfig = await CommandExistsAsync("pkg-config");
        var hasCurlDev = File.Exists("/usr/include/curl/curl.h") ||
                         File.Exists("/usr/include/x86_64-linux-gnu/curl/curl.h");
        var hasNlohmann = File.Exists("/usr/include/nlohmann/json.hpp");
        var hasJq = await CommandExistsAsync("jq");

        if (!hasGit || !hasMake || !hasCmake || !hasGpp || !hasPkgConfig || !hasCurlDev || !hasNlohmann || !hasJq)
        {
            AppendLog("[1/5] Installation des dépendances (git, cmake, g++, make, libcurl, nlohmann-json, jq)...");
            if (!await CommandExistsAsync("apt-get"))
                throw new InvalidOperationException("Dépendances manquantes (git, cmake, g++, make, libcurl-dev, nlohmann-json) et apt-get indisponible.");

            var aptEnv = new Dictionary<string, string> { ["DEBIAN_FRONTEND"] = "noninteractive" };
            await RunLoggedAsync("apt-get", ["update", "-qq"], env: aptEnv);
            await RunLoggedAsync("apt-get", [
                "install", "-y", "-qq",
                "git", "cmake", "build-essential", "pkg-config",
                "libcurl4-openssl-dev", "nlohmann-json3-dev", "jq"
            ], env: aptEnv);
        }
        else
        {
            AppendLog("[1/5] Dépendances déjà présentes.");
        }

        // 2. Sources
        var latest = await FetchLatestReleaseAsync(forceRefresh: true);
        var tag = !string.IsNullOrWhiteSpace(latest.Tag) && SafeGitRefRegex.IsMatch(latest.Tag)
            ? latest.Tag
            : null;

        if (tag != null)
            AppendLog($"[2/5] Dernière release GitHub : {tag}");
        else
            AppendLog("[2/5] [ATTENTION] Aucune release/tag récupéré via l'API GitHub " +
                      "(pas de release, rate limit ou dépôt privé) → branche par défaut du dépôt.");

        var hasRepo = Directory.Exists(Path.Combine(SshMonitorSourceDir, ".git"));
        if (hasRepo)
        {
            try
            {
                await GitAsync("-C", SshMonitorSourceDir, "fetch", "origin", "--tags", "--force", "--prune");
            }
            catch
            {
                AppendLog("git fetch a échoué → suppression et nouveau clone.");
                hasRepo = false;
            }
        }

        if (!hasRepo)
        {
            if (Directory.Exists(SshMonitorSourceDir))
                Directory.Delete(SshMonitorSourceDir, recursive: true);
            await GitAsync("clone", $"{SshMonitorRepoUrl}.git", SshMonitorSourceDir);
            await GitAsync("-C", SshMonitorSourceDir, "fetch", "--tags", "--force");
        }

        string targetRef;
        if (tag != null)
        {
            await GitAsync("-C", SshMonitorSourceDir, "checkout", "--force", $"tags/{tag}");
            targetRef = tag;
        }
        else
        {
            // Détecte la vraie branche par défaut (main, master, ...)
            await RunLoggedAsync("git", ["-c", "safe.directory=*", "-C", SshMonitorSourceDir,
                "remote", "set-head", "origin", "--auto"], env: GitEnv, ignoreError: true);
            var remoteBranch = await GitCaptureAsync("-C", SshMonitorSourceDir, "rev-parse", "--abbrev-ref", "origin/HEAD");
            if (string.IsNullOrWhiteSpace(remoteBranch) || !SafeGitRefRegex.IsMatch(remoteBranch) || remoteBranch == "origin/HEAD")
                remoteBranch = "origin/main";

            var localBranch = remoteBranch.StartsWith("origin/") ? remoteBranch["origin/".Length..] : remoteBranch;
            await GitAsync("-C", SshMonitorSourceDir, "checkout", "--force", "-B", localBranch, remoteBranch);
            targetRef = localBranch;
        }

        var commit = await GitCaptureAsync("-C", SshMonitorSourceDir, "rev-parse", "--short", "HEAD");
        AppendLog($"Sources prêtes : {targetRef} @ {commit}");

        // 3. Compilation (build propre à chaque fois)
        AppendLog("[3/5] Compilation de SSHMonitor (C++20)...");
        var buildDir = Path.Combine(SshMonitorSourceDir, "build");
        if (Directory.Exists(buildDir))
            Directory.Delete(buildDir, recursive: true);
        Directory.CreateDirectory(buildDir);
        await RunLoggedAsync("cmake", [".."], workingDir: buildDir);
        await RunLoggedAsync("make", ["-j2"], workingDir: buildDir);

        var builtBinary = Path.Combine(buildDir, "SSHMonitor");
        if (!File.Exists(builtBinary))
            throw new FileNotFoundException("Binaire SSHMonitor introuvable après compilation.");

        // 4. Installation
        AppendLog("[4/5] Installation dans /opt/ssh-monitor...");
        await StopServiceInternalAsync();

        Directory.CreateDirectory(SshMonitorInstallDir);
        File.Copy(builtBinary, SshMonitorBinaryPath, overwrite: true);
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(SshMonitorBinaryPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        }

        if (!File.Exists(SshMonitorConfigPath))
        {
            SaveConfig(new SshMonitorConfig { WebhookUrl = "", Whitelist = [] });
            AppendLog("Fichier config.json initialisé.");
        }
        else
        {
            AppendLog("Fichier config.json existant conservé.");
        }

        // Le tag GitHub fait foi : sinon "MAJ dispo" reste affiché si version.txt n'a pas été bumpé
        var srcVersionFile = Path.Combine(SshMonitorSourceDir, "version.txt");
        if (tag != null)
            File.WriteAllText(SshMonitorVersionPath, tag + "\n");
        else if (File.Exists(srcVersionFile))
            File.Copy(srcVersionFile, SshMonitorVersionPath, overwrite: true);
        else
            File.WriteAllText(SshMonitorVersionPath, $"{targetRef}-{commit}\n");

        var srcCli = Path.Combine(SshMonitorSourceDir, "sshmonitor");
        if (File.Exists(srcCli))
        {
            File.Copy(srcCli, SshMonitorCliPath, overwrite: true);
            if (OperatingSystem.IsLinux())
            {
                File.SetUnixFileMode(SshMonitorCliPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                    UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            }
        }

        // 5. Service
        AppendLog("[5/5] Démarrage du service ssh-monitor...");
        if (IsSystemdActive())
        {
            var unitContent = $"""
[Unit]
Description=SSH Monitor
After=network.target

[Service]
Type=simple
WorkingDirectory={SshMonitorInstallDir}
ExecStart={SshMonitorBinaryPath}
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
""";
            File.WriteAllText(SshMonitorServiceFile, unitContent);
            await RunLoggedAsync("systemctl", ["daemon-reload"]);
            await RunLoggedAsync("systemctl", ["enable", SshMonitorServiceName]);
            await RunLoggedAsync("systemctl", ["restart", SshMonitorServiceName]);
        }
        else
        {
            StartFallbackProcess();
            AppendLog("Environnement sans systemd : SSHMonitor démarré en arrière-plan.");
        }

        var installedVer = ReadInstalledVersion() ?? targetRef;
        AppendLog($"[OK] SSH-Monitor ({installedVer}) {(isUpdate ? "mis à jour" : "installé")} et actif !");
        FinishTask("succeeded", $"SSH-Monitor {installedVer} {(isUpdate ? "mis à jour" : "installé")} avec succès.");
    }

    private string GetServiceStatus()
    {
        if (IsSystemdActive())
        {
            try
            {
                var (_, stdout, _) = RunCaptureSync("systemctl", ["is-active", SshMonitorServiceName]);
                var state = stdout.Trim().ToLowerInvariant();
                if (state is "active" or "inactive" or "failed" or "activating" or "deactivating")
                    return state;
            }
            catch { }
        }

        return IsFallbackProcessRunning() ? "active" : "inactive";
    }

    private async Task StopServiceInternalAsync()
    {
        if (IsSystemdActive())
        {
            await RunLoggedAsync("systemctl", ["stop", SshMonitorServiceName], ignoreError: true);
        }
        await StopFallbackProcessAsync();
    }

    private bool StartFallbackProcess()
    {
        try
        {
            if (IsFallbackProcessRunning()) return true;

            var psi = new ProcessStartInfo
            {
                FileName = "/bin/sh",
                WorkingDirectory = SshMonitorInstallDir,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add($"nohup '{SshMonitorBinaryPath}' >> '{SshMonitorFallbackLog}' 2>&1 & echo $! > '{SshMonitorFallbackPid}'");

            using var p = Process.Start(psi);
            p?.WaitForExit(3000);
            Thread.Sleep(250);
            return IsFallbackProcessRunning();
        }
        catch
        {
            return false;
        }
    }

    private static async Task StopFallbackProcessAsync()
    {
        try
        {
            if (File.Exists(SshMonitorFallbackPid))
            {
                var raw = (await File.ReadAllTextAsync(SshMonitorFallbackPid)).Trim();
                if (int.TryParse(raw, out var pid) && pid > 1)
                {
                    try
                    {
                        using var proc = Process.GetProcessById(pid);
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(2000);
                    }
                    catch { }
                }
                File.Delete(SshMonitorFallbackPid);
            }
        }
        catch { }
    }

    private static bool IsFallbackProcessRunning()
    {
        try
        {
            if (!File.Exists(SshMonitorFallbackPid)) return false;
            var raw = File.ReadAllText(SshMonitorFallbackPid).Trim();
            if (!int.TryParse(raw, out var pid) || pid <= 1) return false;
            return Directory.Exists($"/proc/{pid}");
        }
        catch
        {
            return false;
        }
    }

    private static bool IsSystemdActive() =>
        File.Exists("/usr/bin/systemctl") && Directory.Exists("/run/systemd/system");

    private static string? ReadInstalledVersion()
    {
        string? fileVer = null;
        try
        {
            if (File.Exists(SshMonitorVersionPath))
            {
                var text = File.ReadAllText(SshMonitorVersionPath).Replace("\r", "").Trim();
                var firstLine = text.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim();
                if (!string.IsNullOrWhiteSpace(firstLine))
                {
                    var eqIdx = firstLine.IndexOf('=');
                    fileVer = eqIdx > 0 ? firstLine[(eqIdx + 1)..].Trim() : firstLine;
                }
            }
        }
        catch { }

        // Si le dépôt source est checkout sur un tag GitHub exact (ex: Beta-1.2.0) plus récent que version.txt
        // (cas où version.txt n'a pas été bumpé dans le tag), le tag Git fait foi pour éviter les faux "MAJ dispo".
        string? gitTag = null;
        try
        {
            if (Directory.Exists(Path.Combine(SshMonitorSourceDir, ".git")))
            {
                var (code, stdout, _) = RunCaptureSync(
                    "git",
                    ["-c", "safe.directory=*", "-C", SshMonitorSourceDir, "describe", "--tags", "--exact-match"]);
                if (code == 0 && !string.IsNullOrWhiteSpace(stdout))
                    gitTag = stdout.Trim();
            }
        }
        catch { }

        if (!string.IsNullOrWhiteSpace(gitTag))
        {
            if (string.IsNullOrWhiteSpace(fileVer) || IsNewerVersion(gitTag, fileVer))
                return gitTag;
        }

        return fileVer;
    }

    private static SshMonitorConfig ReadConfig()
    {
        try
        {
            if (!File.Exists(SshMonitorConfigPath)) return new SshMonitorConfig();
            using var doc = JsonDocument.Parse(File.ReadAllText(SshMonitorConfigPath));
            var root = doc.RootElement;

            var webhook = root.TryGetProperty("webhook_url", out var w) && w.ValueKind == JsonValueKind.String
                ? w.GetString() ?? ""
                : "";

            if (string.Equals(webhook, "YOUR_WEBHOOK_URL", StringComparison.Ordinal))
                webhook = "";

            var whitelist = new List<string>();
            if (root.TryGetProperty("whitelist", out var wl) && wl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in wl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var ip = item.GetString()?.Trim();
                        if (!string.IsNullOrEmpty(ip)) whitelist.Add(ip);
                    }
                }
            }

            return new SshMonitorConfig { WebhookUrl = webhook, Whitelist = whitelist };
        }
        catch
        {
            return new SshMonitorConfig();
        }
    }

    private static void SaveConfig(SshMonitorConfig cfg)
    {
        Directory.CreateDirectory(SshMonitorInstallDir);
        var json = JsonSerializer.Serialize(new
        {
            webhook_url = cfg.WebhookUrl ?? "",
            whitelist = cfg.Whitelist ?? []
        }, new JsonSerializerOptions { WriteIndented = true });

        File.WriteAllText(SshMonitorConfigPath, json);
        if (OperatingSystem.IsLinux())
        {
            try { File.SetUnixFileMode(SshMonitorConfigPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
            catch { }
        }
    }

    private static List<SshConnectedUser> GetConnectedSshUsers()
    {
        var users = new List<SshConnectedUser>();
        try
        {
            var (code, stdout, _) = RunCaptureSync("who", ["-u"]);
            if (code != 0 || string.IsNullOrWhiteSpace(stdout)) return users;

            var now = DateTime.Now;
            foreach (var rawLine in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = rawLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 4) continue;

                var user = parts[0];
                var tty = parts[1];

                var ip = "";
                var parenMatch = Regex.Match(rawLine, @"\(([^)]+)\)");
                if (parenMatch.Success) ip = parenMatch.Groups[1].Value;

                var dateStr = parts.Length > 2 ? parts[2] : "";
                var timeStr = parts.Length > 3 ? parts[3] : "";
                var since = $"{dateStr} {timeStr}".Trim();
                var duration = "—";

                if (DateTime.TryParseExact($"{dateStr} {timeStr}", "yyyy-MM-dd HH:mm",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out var loginDt))
                {
                    var span = now - loginDt;
                    if (span.TotalSeconds >= 0)
                    {
                        duration = span.Days > 0
                            ? $"{span.Days}j {span.Hours:00}h{span.Minutes:00}m"
                            : $"{(int)span.TotalHours:00}h{span.Minutes:00}m";
                    }
                }

                users.Add(new SshConnectedUser
                {
                    User = user,
                    Tty = tty,
                    Ip = string.IsNullOrEmpty(ip) ? "local" : ip,
                    Since = since,
                    Duration = duration
                });
            }
        }
        catch { }

        return users;
    }

    private static List<string> ReadRecentLogs(int limit)
    {
        if (IsSystemdActive())
        {
            try
            {
                var (code, stdout, _) = RunCaptureSync("journalctl", ["-u", SshMonitorServiceName, "-n", limit.ToString(), "--no-pager"]);
                if (code == 0 && !string.IsNullOrWhiteSpace(stdout))
                {
                    return stdout
                        .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                        .Reverse()
                        .ToList();
                }
            }
            catch { }
        }

        try
        {
            if (File.Exists(SshMonitorFallbackLog))
            {
                return File.ReadLines(SshMonitorFallbackLog)
                    .TakeLast(limit)
                    .Reverse()
                    .ToList();
            }
        }
        catch { }

        return [];
    }

    private async Task<(string? Tag, string Url)> FetchLatestReleaseAsync(bool forceRefresh)
    {
        if (!forceRefresh && _latestCache.HasValue &&
            (DateTimeOffset.UtcNow - _latestCache.Value.CheckedAt) < TimeSpan.FromMinutes(10))
        {
            return (_latestCache.Value.Tag, _latestCache.Value.Url);
        }

        await _releaseLock.WaitAsync();
        try
        {
            if (!forceRefresh && _latestCache.HasValue &&
                (DateTimeOffset.UtcNow - _latestCache.Value.CheckedAt) < TimeSpan.FromMinutes(10))
            {
                return (_latestCache.Value.Tag, _latestCache.Value.Url);
            }

            string? tag = null;
            string url = $"{SshMonitorRepoUrl}/releases";

            try
            {
                using var res = await _http.GetAsync($"https://api.github.com/repos/{SshMonitorRepo}/releases/latest");
                if (res.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
                    tag = doc.RootElement.TryGetProperty("tag_name", out var t) ? t.GetString()?.Trim() : null;
                    url = doc.RootElement.TryGetProperty("html_url", out var u) && u.ValueKind == JsonValueKind.String
                        ? u.GetString() ?? url
                        : url;
                }
            }
            catch { }

            if (string.IsNullOrWhiteSpace(tag))
            {
                try
                {
                    using var res = await _http.GetAsync($"https://api.github.com/repos/{SshMonitorRepo}/tags?per_page=20");
                    if (res.IsSuccessStatusCode)
                    {
                        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
                        foreach (var item in doc.RootElement.EnumerateArray())
                        {
                            var name = item.TryGetProperty("name", out var n) ? n.GetString()?.Trim() : null;
                            if (string.IsNullOrWhiteSpace(name) || !SemverRegex.IsMatch(name)) continue;
                            if (tag == null || IsNewerVersion(name, tag))
                                tag = name;
                        }
                        if (tag != null)
                            url = $"{SshMonitorRepoUrl}/releases/tag/{tag}";
                    }
                }
                catch { }
            }

            _latestCache = (tag, url, DateTimeOffset.UtcNow);
            return (tag, url);
        }
        finally
        {
            _releaseLock.Release();
        }
    }

    private static bool IsNewerVersion(string candidate, string current)
    {
        var m1 = SemverRegex.Match(candidate);
        var m2 = SemverRegex.Match(current);
        if (!m1.Success || !m2.Success)
            return !string.Equals(candidate.Trim(), current.Trim(), StringComparison.OrdinalIgnoreCase);

        var (a1, b1, c1) = (int.Parse(m1.Groups[1].Value), int.Parse(m1.Groups[2].Value), int.Parse(m1.Groups[3].Value));
        var (a2, b2, c2) = (int.Parse(m2.Groups[1].Value), int.Parse(m2.Groups[2].Value), int.Parse(m2.Groups[3].Value));
        if (a1 != a2) return a1 > a2;
        if (b1 != b2) return b1 > b2;
        return c1 > c2;
    }

    private static bool IsValidIp(string ip) =>
        !string.IsNullOrWhiteSpace(ip) && IPAddress.TryParse(ip, out _);

    private void FinishTask(string state, string message)
    {
        lock (_taskLock)
        {
            _busy = false;
            _busyAction = null;
            _lastTaskState = state;
            _lastTaskMessage = message;
        }
    }

    private void AppendLog(string line)
    {
        try { File.AppendAllText(_taskLogPath, line + "\n"); }
        catch { }
    }

    private string ReadTaskLogTail()
    {
        try
        {
            if (!File.Exists(_taskLogPath)) return "";
            return string.Join('\n', File.ReadLines(_taskLogPath).TakeLast(30));
        }
        catch { return ""; }
    }

    private async Task<bool> CommandExistsAsync(string cmd)
    {
        try
        {
            var (code, _, _) = await RunCaptureAsync("which", [cmd]);
            return code == 0;
        }
        catch
        {
            return false;
        }
    }

    // Git sans prompt interactif et sans blocage "dubious ownership"
    private Task GitAsync(params string[] args) =>
        RunLoggedAsync("git", ["-c", "safe.directory=*", .. args], env: GitEnv);

    private static async Task<string> GitCaptureAsync(params string[] args)
    {
        var (_, stdout, _) = await RunCaptureAsync("git", ["-c", "safe.directory=*", .. args], env: GitEnv);
        return stdout.Trim();
    }

    private async Task RunLoggedAsync(
        string fileName,
        string[] args,
        string? workingDir = null,
        Dictionary<string, string>? env = null,
        bool ignoreError = false)
    {
        var (code, stdout, stderr) = await RunCaptureAsync(fileName, args, workingDir, env);
        if (!string.IsNullOrWhiteSpace(stdout)) AppendLog(stdout.TrimEnd());
        if (!string.IsNullOrWhiteSpace(stderr)) AppendLog(stderr.TrimEnd());
        if (!ignoreError && code != 0)
            throw new InvalidOperationException($"La commande '{fileName} {string.Join(' ', args)}' a échoué (code {code}).");
    }

    private static async Task<(int Code, string Stdout, string Stderr)> RunCaptureAsync(
        string fileName,
        string[] args,
        string? workingDir = null,
        Dictionary<string, string>? env = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        if (!string.IsNullOrEmpty(workingDir)) psi.WorkingDirectory = workingDir;
        if (env != null)
        {
            foreach (var (k, v) in env) psi.Environment[k] = v;
        }
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Impossible de lancer {fileName}");
        var outTask = proc.StandardOutput.ReadToEndAsync();
        var errTask = proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();
        return (proc.ExitCode, await outTask, await errTask);
    }

    private static (int Code, string Stdout, string Stderr) RunCaptureSync(string fileName, string[] args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi);
        if (proc == null) return (-1, "", "");
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(3000);
        return (proc.ExitCode, stdout, stderr);
    }
}