using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Alerts;

namespace Linux_Monitor_API.Services.Modules;

public sealed class BackupRestoreService(
    ILogger<BackupRestoreService> logger,
    DiscordAlertService discord)
{
    private const string Repository = "Tools-Linux/Linux-Monitor-Backup";
    private const string RepositoryUrl = "https://github.com/Tools-Linux/Linux-Monitor-Backup";
    private const string SourceDirectory = "/opt/linux-monitor-backup-src";
    private const string InstallScript = SourceDirectory + "/install.sh";
    private const string BinaryPath = "/usr/local/bin/linux-monitor-backup";
    private const string ConfigPath = "/etc/linux-monitor-backup/config.json";
    private const string VersionPath = "/opt/linux-monitor-backup/version.txt";
    private const string DataDirectoryDefault = "/var/backups/linux-monitor";
    private static readonly Regex SafeVersion = new(@"^[vV]?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$", RegexOptions.Compiled);
    private static readonly Regex SafeBackupId = new(@"^backup-\d{8}T\d{6}Z-[a-f0-9]{8}\.tar\.gz$", RegexOptions.Compiled);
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

        return new ModuleSummary
        {
            Id = "backup-restore",
            Name = "Linux-Monitor Backup",
            Description = "Planifie des sauvegardes locales et permet de restaurer une archive depuis le Dashboard.",
            Category = "Sauvegarde",
            Repo = Repository,
            RepoUrl = RepositoryUrl,
            Installed = installed,
            Running = installed && GetTimerStatus() == "active",
            ServiceStatus = installed ? GetTimerStatus() : "not-installed",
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

    public async Task<BackupRestoreDetails> GetDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSummaryAsync(forceRefresh);
        var details = new BackupRestoreDetails { Summary = summary };
        if (!summary.Installed)
            return details;

        try
        {
            details.Config = JsonSerializer.Deserialize<BackupRestoreConfig>(
                await File.ReadAllTextAsync(ConfigPath), JsonOptions) ?? new BackupRestoreConfig();
            ApplyDiscordSettings(details.Config);
            var (listCode, listOutput, listError) = await RunCaptureAsync("list");
            if (listCode == 0)
                details.Backups = JsonSerializer.Deserialize<List<BackupArchiveInfo>>(listOutput, JsonOptions) ?? [];
            else
                logger.LogWarning("Unable to list backup archives: {Error}", listError);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to read Linux-Monitor Backup configuration.");
        }

        details.TimerStatus = GetTimerStatus();
        return details;
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool update)
    {
        var action = update ? "update" : "install";
        if (!TryStartTask(action, update ? "Mise à jour du module de sauvegarde..." : "Installation du module de sauvegarde..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor Backup.");

        _ = Task.Run(async () =>
        {
            try
            {
                await InstallOrUpdateAsync();
                FinishTask("succeeded", update ? "Module de sauvegarde mis à jour." : "Module de sauvegarde installé.");
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                logger.LogError(ex, "Linux-Monitor Backup {Action} failed.", action);
                FinishTask("failed", $"Échec de l'{(update ? "mise à jour" : "installation")} : {ex.Message}");
            }
        });

        return (true, update ? "Mise à jour du module lancée en arrière-plan." : "Installation du module lancée en arrière-plan.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        if (!TryStartTask("uninstall", "Désinstallation du module de sauvegarde..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor Backup.");

        _ = Task.Run(async () =>
        {
            try
            {
                await RunCaptureCommandAsync("/bin/bash", [InstallScript, "uninstall"]);
                FinishTask("succeeded", "Module supprimé ; configuration et archives conservées.");
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                logger.LogError(ex, "Linux-Monitor Backup uninstall failed.");
                FinishTask("failed", $"Échec de la désinstallation : {ex.Message}");
            }
        });

        return (true, "Désinstallation du module lancée en arrière-plan.");
    }

    public (bool Ok, string Message) TriggerBackup()
    {
        if (!File.Exists(BinaryPath))
            return (false, "Linux-Monitor Backup n'est pas installé.");
        if (!TryStartTask("backup", "Création d'une sauvegarde manuelle..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor Backup.");

        StartCliTask("backup", []);
        return (true, "Sauvegarde démarrée.");
    }

    public (bool Ok, string Message) TriggerRestore(string backupId)
    {
        if (!File.Exists(BinaryPath))
            return (false, "Linux-Monitor Backup n'est pas installé.");
        if (string.IsNullOrWhiteSpace(backupId) || !SafeBackupId.IsMatch(backupId))
            return (false, "Identifiant de sauvegarde invalide.");
        if (!TryStartTask("restore", $"Restauration de {backupId} en cours..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor Backup.");

        StartCliTask("restore", [backupId, "--yes"]);
        return (true, $"Restauration de {backupId} démarrée.");
    }

    public async Task<FileStream?> OpenBackupArchiveAsync(string backupId)
    {
        if (!SafeBackupId.IsMatch(backupId))
            return null;

        var config = await ReadConfigAsync();
        if (!Path.IsPathFullyQualified(config.Destination))
            return null;

        var destination = Path.GetFullPath(config.Destination);
        if (destination == Path.GetPathRoot(destination) ||
            !Directory.Exists(destination) ||
            (File.GetAttributes(destination) & FileAttributes.ReparsePoint) != 0)
            return null;

        var archivePath = Path.GetFullPath(Path.Combine(destination, backupId));
        var destinationPrefix = Path.EndsInDirectorySeparator(destination)
            ? destination
            : destination + Path.DirectorySeparatorChar;
        if (!archivePath.StartsWith(destinationPrefix, StringComparison.Ordinal) ||
            !File.Exists(archivePath) ||
            (File.GetAttributes(archivePath) & FileAttributes.ReparsePoint) != 0)
            return null;

        return new FileStream(
            archivePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
    }

    public async Task<(bool Ok, string Message, BackupRestoreConfig Config)> UpdateConfigAsync(
        BackupRestoreConfigRequest request)
    {
        var current = await ReadConfigAsync();
        if (!File.Exists(BinaryPath))
            return (false, "Linux-Monitor Backup n'est pas installé.", current);
        if (request.Sources is null || request.Sources.Count is < 1 or > 20 ||
            request.Sources.Any(path => string.IsNullOrWhiteSpace(path) ||
                !Path.IsPathFullyQualified(path) || Path.GetFullPath(path) == Path.GetPathRoot(path)))
            return (false, "Choisissez entre 1 et 20 chemins absolus, différents de la racine /.", current);
        if (string.IsNullOrWhiteSpace(request.Destination) ||
            !Path.IsPathFullyQualified(request.Destination) ||
            Path.GetFullPath(request.Destination) == Path.GetPathRoot(request.Destination) ||
            request.Retention is < 1 or > 365 ||
            request.Schedule is not ("daily" or "weekly"))
            return (false, "Destination, rétention (1–365) ou fréquence invalide.", current);
        if (!TryStartTask("configure", "Enregistrement de la planification..."))
            return (false, "Une opération est déjà en cours sur Linux-Monitor Backup.", current);

        try
        {
            var args = new List<string> { "configure", "--sources-json",
                JsonSerializer.Serialize(request.Sources), "--destination", request.Destination, "--retention", request.Retention.ToString(),
                "--schedule", request.Schedule };
            var supportsEnabledConfig = SupportsEnabledConfig();
            if (supportsEnabledConfig)
            {
                args.Add("--enabled");
                args.Add(request.Enabled ? "true" : "false");
            }

            var (code, output, error) = await RunCaptureAsync(args.ToArray());
            if (code != 0)
            {
                FinishTask("failed", error);
                return (false, error, current);
            }

            var webhook = (request.DiscordWebhookUrl ?? "").Trim();
            if (!string.IsNullOrEmpty(webhook) && !DiscordAlertService.IsValidDiscordWebhookUrl(webhook))
            {
                FinishTask("failed", "URL de webhook Discord invalide.");
                return (false, "URL de webhook Discord invalide.", current);
            }

            var updated = JsonSerializer.Deserialize<BackupRestoreConfig>(output, JsonOptions) ?? request.ToConfig();
            updated.Enabled = request.Enabled;
            updated.NotifyDiscord = request.NotifyDiscord;
            updated.DiscordWebhookUrl = webhook;
            SaveDiscordSettings(updated.NotifyDiscord, updated.DiscordWebhookUrl);
            if (!supportsEnabledConfig)
            {
                await SetAutomaticTimerAsync(request.Enabled);
                await PersistBackupConfigAsync(updated);
            }

            FinishTask("succeeded", "Configuration de sauvegarde enregistrée.");
            return (true, "Configuration enregistrée.", updated);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Linux-Monitor Backup configuration update failed.");
            FinishTask("failed", ex.Message);
            return (false, ex.Message, current);
        }
    }

    private async Task InstallOrUpdateAsync()
    {
        AppendLog("[1/3] Récupération du dépôt et de la dernière version...");
        var latest = await GetLatestVersionAsync(forceRefresh: true);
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

        if (string.IsNullOrWhiteSpace(latest.Version) || !SafeVersion.IsMatch(latest.Version))
            throw new InvalidOperationException("Aucune Release GitHub publiée avec un tag de version valide.");

        await RunLoggedAsync("git", ["-C", SourceDirectory, "checkout", "--force", $"tags/{latest.Version}"]);

        AppendLog("[2/3] Installation du minuteur et de l'outil de sauvegarde...");
        await RunLoggedAsync("/bin/bash", [InstallScript, "install"]);
        AppendLog("[3/3] Installation terminée.");
    }

    private void StartCliTask(string action, string[] args)
    {
        _ = Task.Run(async () =>
        {
            var (notify, webhook) = ReadDiscordSettings();
            var isBackup = action == "backup";
            var archiveArg = !isBackup && args.Length > 0 ? args[0] : null;
            try
            {
                var result = await RunCaptureAsync([action, .. args]);
                if (result.ExitCode != 0)
                    throw new InvalidOperationException(result.Error);
                if (!string.IsNullOrWhiteSpace(result.Output))
                    AppendLog(result.Output.Trim());
                FinishTask("succeeded", isBackup ? "Sauvegarde terminée." : "Restauration terminée.");

                if (notify)
                {
                    await discord.SendModuleEmbedAsync(
                        "Backup",
                        isBackup ? "🟢 Sauvegarde créée avec succès" : "🟠 Restauration d'archive exécutée",
                        isBackup
                            ? $"Une nouvelle archive de sauvegarde a été créée sur **{Environment.MachineName}**."
                            : $"L'archive `{archiveArg ?? "inconnue"}` a été restaurée sur **{Environment.MachineName}**.",
                        isBackup ? 0x10B981 : 0xF59E0B,
                        [
                            new { name = "Opération", value = isBackup ? "Sauvegarde" : "Restauration", inline = true },
                            new { name = "Statut", value = "Succès", inline = true }
                        ],
                        webhook);
                }
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                logger.LogError(ex, "Linux-Monitor Backup task {Action} failed.", action);
                FinishTask("failed", ex.Message);

                if (notify)
                {
                    var errText = ex.Message.Length > 300 ? ex.Message[..300] : ex.Message;
                    await discord.SendModuleEmbedAsync(
                        "Backup",
                        isBackup ? "🔴 Échec de la sauvegarde" : "🔴 Échec de la restauration",
                        $"L'opération de {(isBackup ? "sauvegarde" : "restauration")} a échoué sur **{Environment.MachineName}**.",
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
        return Path.Combine(dataDir, "module-discord-backup.json");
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

    private static void ApplyDiscordSettings(BackupRestoreConfig cfg)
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
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr) ? $"{executable} exited with code {code}." : stderr.Trim());
    }

    private static async Task<(int ExitCode, string Output, string Error)> RunCaptureAsync(params string[] args) =>
        await RunCaptureCommandAsync(BinaryPath, args);

    private static async Task<(int ExitCode, string Output, string Error)> RunCaptureCommandAsync(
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

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Impossible de démarrer {executable}.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await stdoutTask, await stderrTask);
    }

    private static bool SupportsEnabledConfig()
    {
        if (!File.Exists(VersionPath))
            return false;
        var match = Regex.Match(File.ReadAllText(VersionPath).Trim(), @"\d+\.\d+\.\d+");
        return System.Version.TryParse(match.Value, out var version) &&
            version.CompareTo(new System.Version(1, 1, 0)) >= 0;
    }

    private static async Task SetAutomaticTimerAsync(bool enabled)
    {
        var args = new[]
        {
            enabled ? "enable" : "disable",
            "--now",
            "linux-monitor-backup.timer"
        };
        var (code, output, error) = await RunCaptureCommandAsync("systemctl", args);
        if (code != 0)
        {
            var detail = !string.IsNullOrWhiteSpace(error)
                ? error.Trim()
                : !string.IsNullOrWhiteSpace(output)
                    ? output.Trim()
                    : $"systemctl {args[0]} failed with exit code {code}.";
            throw new InvalidOperationException(detail);
        }
    }

    private static async Task PersistBackupConfigAsync(BackupRestoreConfig config)
    {
        var tempPath = ConfigPath + ".tmp";
        var jsonOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true };
        var streamOptions = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous
        };
        if (!OperatingSystem.IsWindows())
            streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        try
        {
            await using (var stream = new FileStream(tempPath, streamOptions))
            {
                await JsonSerializer.SerializeAsync(stream, config, jsonOptions);
                await stream.FlushAsync();
            }
            File.Move(tempPath, ConfigPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
                File.Delete(tempPath);
        }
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
                logger.LogWarning("Unable to find a published Linux-Monitor Backup release: GitHub returned {StatusCode}.",
                    response.StatusCode);
            }
        }
        catch (HttpRequestException ex)
        {
            logger.LogWarning(ex, "Unable to check Linux-Monitor Backup releases.");
        }
        catch (TaskCanceledException ex)
        {
            logger.LogWarning(ex, "Timed out while checking Linux-Monitor Backup releases.");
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

    private async Task<BackupRestoreConfig> ReadConfigAsync()
    {
        try
        {
            if (File.Exists(ConfigPath))
                return JsonSerializer.Deserialize<BackupRestoreConfig>(await File.ReadAllTextAsync(ConfigPath), JsonOptions)
                    ?? new BackupRestoreConfig();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to read Linux-Monitor Backup config.");
        }
        return new BackupRestoreConfig { Sources = [], Destination = DataDirectoryDefault };
    }

    private static string GetTimerStatus()
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = "systemctl",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            startInfo.ArgumentList.Add("is-active");
            startInfo.ArgumentList.Add("linux-monitor-backup.timer");
            using var process = Process.Start(startInfo);
            if (process == null) return "unavailable";
            var output = process.StandardOutput.ReadToEnd().Trim();
            process.WaitForExit(3000);
            return process.ExitCode == 0 ? output : "inactive";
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
            if (_busy) return false;
            _busy = true;
            _busyAction = action;
            _lastTaskState = "running";
            _lastTaskMessage = message;
            _lastTaskLog = $"[{DateTimeOffset.UtcNow:O}] {message}\n";
            return true;
        }
    }

    private void AppendLog(string line)
    {
        lock (_taskLock)
        {
            _lastTaskLog += line + Environment.NewLine;
            if (_lastTaskLog.Length > 12000)
                _lastTaskLog = _lastTaskLog[^12000..];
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

internal static class BackupRestoreConfigExtensions
{
    public static BackupRestoreConfig ToConfig(this BackupRestoreConfigRequest request) => new()
    {
        Enabled = request.Enabled,
        Sources = [.. request.Sources],
        Destination = request.Destination,
        Retention = request.Retention,
        Schedule = request.Schedule
    };
}
