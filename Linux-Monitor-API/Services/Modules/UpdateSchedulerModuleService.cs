using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Alerts;

namespace Linux_Monitor_API.Services.Modules;

public sealed class UpdateSchedulerModuleService(
    ILogger<UpdateSchedulerModuleService> logger,
    DiscordAlertService discord)
{
    private const string Repository = "Tools-Linux/Linux-Monitor-System-Updates";
    private const string RepositoryUrl = "https://github.com/Tools-Linux/Linux-Monitor-System-Updates";
    private const string SourceDirectory = "/opt/linux-monitor-system-updates-src";
    private const string InstallScript = SourceDirectory + "/install.sh";
    private const string BinaryPath = "/usr/local/bin/linux-monitor-system-updates";
    private const string ConfigPath = "/etc/linux-monitor-system-updates/config.json";
    private const string VersionPath = "/opt/linux-monitor-system-updates/version.txt";
    private static readonly Regex SafeVersion = new(@"^[vV]?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$", RegexOptions.Compiled);
    private static readonly Regex SafeTime = new(@"^(?:[01]\d|2[0-3]):[0-5]\d$", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly HttpClient _httpClient = CreateHttpClient();
    private readonly object _taskLock = new();
    private DateTimeOffset _latestCheckedAt = DateTimeOffset.MinValue;
    private string? _latestVersion;
    private string _releaseUrl = RepositoryUrl + "/releases";
    private bool _busy;
    private string? _busyAction;
    private string _lastTaskState = "idle";
    private string _lastTaskMessage = "";
    private string _lastTaskLog = "";

    public async Task<ModuleSummary> GetSummaryAsync(bool forceRefresh = false)
    {
        var latest = await GetLatestVersionAsync(forceRefresh);
        var installed = File.Exists(BinaryPath) && File.Exists(ConfigPath);
        var installedVersion = installed && File.Exists(VersionPath)
            ? (await File.ReadAllTextAsync(VersionPath)).Trim()
            : null;

        bool busy;
        string? busyAction;
        string taskState;
        string taskMessage;
        string taskLog;
        lock (_taskLock)
        {
            busy = _busy;
            busyAction = _busyAction;
            taskState = _lastTaskState;
            taskMessage = _lastTaskMessage;
            taskLog = _lastTaskLog;
        }

        var timerStatus = installed ? await GetTimerStatusAsync() : "not-installed";
        return new ModuleSummary
        {
            Id = "system-updates",
            Name = "Linux-Monitor System Updates",
            Description = "Planifie les mises à jour APT et les redémarrages nécessaires.",
            Category = "Maintenance",
            Repo = Repository,
            RepoUrl = RepositoryUrl,
            Installed = installed,
            Running = timerStatus == "active",
            ServiceStatus = timerStatus,
            InstalledVersion = installedVersion,
            LatestVersion = latest.Version,
            UpdateAvailable = installed && IsNewerVersion(latest.Version, installedVersion),
            ReleaseUrl = latest.Url,
            Busy = busy,
            BusyAction = busyAction,
            LastTaskState = taskState,
            LastTaskMessage = taskMessage,
            LastTaskLog = taskLog
        };
    }

    public async Task<UpdateSchedulerDetails> GetDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSummaryAsync(forceRefresh);
        var details = new UpdateSchedulerDetails { Summary = summary };
        if (!summary.Installed)
            return details;

        try
        {
            details.Config = JsonSerializer.Deserialize<UpdateSchedulerConfig>(
                await File.ReadAllTextAsync(ConfigPath), JsonOptions) ?? new UpdateSchedulerConfig();
            ApplyDiscordSettings(details.Config);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to read Linux-Monitor System Updates configuration.");
        }

        details.TimerStatus = await GetTimerStatusAsync();
        return details;
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool update)
    {
        var action = update ? "update" : "install";
        if (!TryStartTask(action, update
                ? "Mise à jour du module système..."
                : "Installation du module système..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor System Updates.");

        _ = Task.Run(async () =>
        {
            try
            {
                await InstallOrUpdateAsync();
                FinishTask("succeeded", update
                    ? "Module de mises à jour système mis à jour."
                    : "Module de mises à jour système installé.");
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                logger.LogError(ex, "Linux-Monitor System Updates {Action} failed.", action);
                FinishTask("failed", $"Échec de l'{(update ? "mise à jour" : "installation")} : {ex.Message}");
            }
        });

        return (true, update
            ? "Mise à jour du module lancée en arrière-plan."
            : "Installation du module lancée en arrière-plan.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        if (!TryStartTask("uninstall", "Désinstallation du module système..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor System Updates.");

        _ = Task.Run(async () =>
        {
            try
            {
                await RunLoggedAsync("/bin/bash", [InstallScript, "uninstall"]);
                FinishTask("succeeded", "Module de mises à jour système supprimé.");
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                logger.LogError(ex, "Linux-Monitor System Updates uninstall failed.");
                FinishTask("failed", $"Échec de la désinstallation : {ex.Message}");
            }
        });

        return (true, "Désinstallation du module lancée en arrière-plan.");
    }

    public (bool Ok, string Message) TriggerUpdate()
    {
        if (!File.Exists(BinaryPath))
            return (false, "Linux-Monitor System Updates n'est pas installé.");
        if (!TryStartTask("run", "Mise à jour APT manuelle en cours..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor System Updates.");

        StartCliTask("run", []);
        return (true, "Mise à jour APT démarrée. Le lancement manuel ne déclenche pas de redémarrage automatique.");
    }

    public async Task<(bool Ok, string Message, UpdateSchedulerConfig Config)> UpdateConfigAsync(
        UpdateSchedulerConfigRequest request)
    {
        var current = await ReadConfigAsync();
        if (!File.Exists(BinaryPath))
            return (false, "Linux-Monitor System Updates n'est pas installé.", current);
        if (request.Schedule is not ("daily" or "weekly") || !SafeTime.IsMatch(request.Time))
            return (false, "Choisissez une fréquence daily ou weekly et une heure au format HH:MM.", current);
        if (!TryStartTask("configure", "Enregistrement de la planification système..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor System Updates.", current);

        var webhook = (request.DiscordWebhookUrl ?? "").Trim();
        if (!string.IsNullOrEmpty(webhook) && !DiscordAlertService.IsValidDiscordWebhookUrl(webhook))
            return (false, "URL de webhook Discord invalide.", current);

        var config = new UpdateSchedulerConfig
        {
            Enabled = request.Enabled,
            Schedule = request.Schedule,
            Time = request.Time,
            RebootIfRequired = request.RebootIfRequired,
            NotifyDiscord = request.NotifyDiscord,
            DiscordWebhookUrl = webhook
        };

        try
        {
            var args = new[]
            {
                "configure",
                "--enabled", config.Enabled ? "true" : "false",
                "--schedule", config.Schedule,
                "--time", config.Time,
                "--reboot-if-required", config.RebootIfRequired ? "true" : "false"
            };
            var (code, output, error) = await RunCaptureCommandAsync(BinaryPath, args);
            if (code != 0)
            {
                FinishTask("failed", error);
                return (false, error, current);
            }

            SaveDiscordSettings(config.NotifyDiscord, config.DiscordWebhookUrl);
            if (!string.IsNullOrWhiteSpace(output))
                AppendLog(output.Trim());
            FinishTask("succeeded", "Planification des mises à jour enregistrée.");
            return (true, "Configuration enregistrée.", config);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Linux-Monitor System Updates configuration update failed.");
            FinishTask("failed", ex.Message);
            return (false, ex.Message, current);
        }
    }

    private async Task InstallOrUpdateAsync()
    {
        AppendLog("[1/3] Vérification de la dernière Release GitHub publiée...");
        var latest = await GetLatestVersionAsync(forceRefresh: true);
        if (string.IsNullOrWhiteSpace(latest.Version) || !SafeVersion.IsMatch(latest.Version))
            throw new InvalidOperationException("Aucune Release GitHub publiée avec un tag de version valide.");

        Directory.CreateDirectory(Path.GetDirectoryName(SourceDirectory)!);
        if (Directory.Exists(Path.Combine(SourceDirectory, ".git")))
        {
            await RunLoggedAsync("git", ["-C", SourceDirectory, "fetch", "--tags", "--force", "--prune"]);
        }
        else
        {
            if (Directory.Exists(SourceDirectory))
                Directory.Delete(SourceDirectory, recursive: true);
            await RunLoggedAsync("git", ["clone", $"{RepositoryUrl}.git", SourceDirectory]);
        }

        await RunLoggedAsync("git", ["-C", SourceDirectory, "checkout", "--force", $"tags/{latest.Version}"]);
        AppendLog("[2/3] Installation du minuteur systemd et du gestionnaire APT...");
        await RunLoggedAsync("/bin/bash", [InstallScript, "install"]);
        AppendLog("[3/3] Installation terminée.");
    }

    private void StartCliTask(string action, string[] args)
    {
        _ = Task.Run(async () =>
        {
            var (notify, webhook) = ReadDiscordSettings();
            try
            {
                var result = await RunCaptureCommandAsync(BinaryPath, [action, .. args]);
                if (result.ExitCode != 0)
                    throw new InvalidOperationException(result.Error);
                if (!string.IsNullOrWhiteSpace(result.Output))
                    AppendLog(result.Output.Trim());
                FinishTask("succeeded", "Mise à jour système terminée.");

                if (notify && action == "run")
                {
                    var rebootReq = File.Exists("/var/run/reboot-required");
                    await discord.SendModuleEmbedAsync(
                        "System Updates",
                        "🟢 Mise à jour système APT terminée",
                        $"La mise à jour APT s'est terminée avec succès sur **{Environment.MachineName}**.",
                        rebootReq ? 0xF59E0B : 0x10B981,
                        [
                            new { name = "Statut", value = "Succès", inline = true },
                            new { name = "Redémarrage requis", value = rebootReq ? "Oui (`/var/run/reboot-required`)" : "Non", inline = true }
                        ],
                        webhook);
                }
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                logger.LogError(ex, "Linux-Monitor System Updates task {Action} failed.", action);
                FinishTask("failed", ex.Message);

                if (notify && action == "run")
                {
                    var errText = ex.Message.Length > 300 ? ex.Message[..300] : ex.Message;
                    await discord.SendModuleEmbedAsync(
                        "System Updates",
                        "🔴 Échec de la mise à jour système APT",
                        $"La mise à jour APT a échoué sur **{Environment.MachineName}**.",
                        0xEF4444,
                        [new { name = "Erreur", value = $"`{errText}`", inline = false }],
                        webhook);
                }
            }
        });
    }

    private static string GetDiscordSidecarPath()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        return Path.Combine(dataDir, "module-discord-system-updates.json");
    }

    private static (bool Notify, string Webhook) ReadDiscordSettings()
    {
        try
        {
            var path = GetDiscordSidecarPath();
            if (!File.Exists(path)) return (false, "");
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var notify = doc.RootElement.TryGetProperty("notifyDiscord", out var n) && n.ValueKind == JsonValueKind.True;
            var url = doc.RootElement.TryGetProperty("discordWebhookUrl", out var w) && w.ValueKind == JsonValueKind.String ? w.GetString() ?? "" : "";
            return (notify, url);
        }
        catch { return (false, ""); }
    }

    private static void ApplyDiscordSettings(UpdateSchedulerConfig cfg)
    {
        var (notify, webhook) = ReadDiscordSettings();
        cfg.NotifyDiscord = notify;
        cfg.DiscordWebhookUrl = webhook;
    }

    private static void SaveDiscordSettings(bool notify, string webhook)
    {
        var path = GetDiscordSidecarPath();
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(new { notifyDiscord = notify, discordWebhookUrl = webhook }));
        if (OperatingSystem.IsLinux())
        {
            try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
        }
        File.Move(tmp, path, overwrite: true);
    }

    private async Task RunLoggedAsync(string executable, string[] args)
    {
        var (code, stdout, stderr) = await RunCaptureCommandAsync(executable, args);
        if (!string.IsNullOrWhiteSpace(stdout)) AppendLog(stdout.Trim());
        if (!string.IsNullOrWhiteSpace(stderr)) AppendLog(stderr.Trim());
        if (code != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr)
                ? $"{executable} exited with code {code}."
                : stderr.Trim());
    }

    private async Task<(int ExitCode, string Output, string Error)> RunCaptureCommandAsync(
        string executable, string[] args)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var arg in args)
            startInfo.ArgumentList.Add(arg);
        startInfo.Environment["GIT_TERMINAL_PROMPT"] = "0";
        startInfo.Environment["DEBIAN_FRONTEND"] = "noninteractive";

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Impossible de démarrer {executable}.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await stdoutTask, await stderrTask);
    }

    private async Task<(string? Version, string Url)> GetLatestVersionAsync(bool forceRefresh)
    {
        if (!forceRefresh && DateTimeOffset.UtcNow - _latestCheckedAt < TimeSpan.FromMinutes(10))
            return (_latestVersion, _releaseUrl);
        try
        {
            using var response = await _httpClient.GetAsync($"https://api.github.com/repos/{Repository}/releases/latest");
            if (response.IsSuccessStatusCode)
            {
                using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                _latestVersion = document.RootElement.TryGetProperty("tag_name", out var tag) ? tag.GetString() : null;
                _releaseUrl = document.RootElement.TryGetProperty("html_url", out var url)
                    ? url.GetString() ?? RepositoryUrl + "/releases"
                    : RepositoryUrl + "/releases";
            }
            else
            {
                _latestVersion = null;
                _releaseUrl = RepositoryUrl + "/releases";
                logger.LogWarning("Unable to find a published Linux-Monitor System Updates release: GitHub returned {StatusCode}.",
                    response.StatusCode);
            }
        }
        catch (HttpRequestException ex)
        {
            logger.LogWarning(ex, "Unable to check Linux-Monitor System Updates releases.");
        }
        catch (TaskCanceledException ex)
        {
            logger.LogWarning(ex, "Timed out while checking Linux-Monitor System Updates releases.");
        }
        catch (JsonException ex)
        {
            logger.LogWarning(ex, "GitHub returned invalid Linux-Monitor System Updates release data.");
        }

        _latestCheckedAt = DateTimeOffset.UtcNow;
        return (_latestVersion, _releaseUrl);
    }

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    private static bool IsNewerVersion(string? latest, string? installed)
    {
        if (string.IsNullOrWhiteSpace(latest) || string.IsNullOrWhiteSpace(installed))
            return false;
        static int[] Parts(string value) => Regex.Match(value, @"(\d+)\.(\d+)\.(\d+)")
            .Groups.Cast<Group>().Skip(1).Take(3).Select(group => int.TryParse(group.Value, out var n) ? n : 0).ToArray();
        var a = Parts(latest);
        var b = Parts(installed);
        for (var i = 0; i < 3; i++)
        {
            if (a[i] != b[i]) return a[i] > b[i];
        }
        return false;
    }

    private async Task<UpdateSchedulerConfig> ReadConfigAsync()
    {
        try
        {
            if (File.Exists(ConfigPath))
                return JsonSerializer.Deserialize<UpdateSchedulerConfig>(
                    await File.ReadAllTextAsync(ConfigPath), JsonOptions) ?? new UpdateSchedulerConfig();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to read Linux-Monitor System Updates configuration.");
        }

        return new UpdateSchedulerConfig();
    }

    private async Task<string> GetTimerStatusAsync()
    {
        try
        {
            var (code, output, _) = await RunCaptureCommandAsync(
                "systemctl", ["is-active", "linux-monitor-system-updates.timer"]);
            return code == 0 ? output.Trim() : string.IsNullOrWhiteSpace(output) ? "inactive" : output.Trim();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return "unavailable";
        }
    }

    private bool TryStartTask(string action, string message)
    {
        lock (_taskLock)
        {
            if (_busy)
                return false;
            _busy = true;
            _busyAction = action;
            _lastTaskState = "running";
            _lastTaskMessage = message;
            _lastTaskLog = "";
            return true;
        }
    }

    private void AppendLog(string line)
    {
        lock (_taskLock)
        {
            _lastTaskLog = string.IsNullOrEmpty(_lastTaskLog) ? line : $"{_lastTaskLog}\n{line}";
            if (_lastTaskLog.Length > 16000)
                _lastTaskLog = _lastTaskLog[^16000..];
        }
    }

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
}
