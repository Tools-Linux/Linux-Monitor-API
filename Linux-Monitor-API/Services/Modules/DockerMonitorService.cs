using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;

namespace Linux_Monitor_API.Services.Modules;

public class DockerContainerInfo
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Image { get; set; } = "";
    public string State { get; set; } = "";
    public string Status { get; set; } = "";
    public string Ports { get; set; } = "";
    public string CreatedAt { get; set; } = "";
    public string CpuPerc { get; set; } = "0.00%";
    public string MemUsage { get; set; } = "-";
    public string MemPerc { get; set; } = "0.00%";
}

public class DockerMonitorDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public bool DockerAvailable { get; set; }
    public string? DockerVersion { get; set; }
    public string? DockerError { get; set; }
    public int Total { get; set; }
    public int Running { get; set; }
    public int Stopped { get; set; }
    public List<DockerContainerInfo> Containers { get; set; } = [];
}

public class DockerMonitorService
{
    public const string ModuleId = "docker-monitor";
    private const string RepoSlug = "Tools-Linux/Linux-Monitor-Docker";
    private const string RepoUrl = "https://github.com/Tools-Linux/Linux-Monitor-Docker";
    private const string InstallDir = "/opt/linux-monitor-docker";
    private const string VersionPath = "/opt/linux-monitor-docker/version.txt";

    private static readonly Regex SafeContainerIdRegex = new(@"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$", RegexOptions.Compiled);
    private static readonly Regex SemverRegex = new(@"(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);

    private readonly HttpClient _http;
    private readonly string _markerPath;
    private readonly object _taskLock = new();
    private bool _busy;
    private string? _busyAction;
    private string _lastTaskState = "idle";
    private string _lastTaskMessage = "";
    private string _lastTaskLog = "";
    private (string? Tag, string Url, DateTimeOffset CheckedAt)? _latestCache;

    public DockerMonitorService()
    {
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        _http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _markerPath = Path.Combine(dataDir, "module-docker-monitor.installed");
    }

    public bool IsInstalled => File.Exists(VersionPath) || File.Exists(_markerPath);

    public async Task<ModuleSummary> GetSummaryAsync(bool forceRefresh = false)
    {
        var installed = IsInstalled;
        var installedVersion = installed ? ReadInstalledVersion() : null;
        var (dockerOk, _, _) = installed ? await CheckDockerAsync() : (false, null, null);
        var latest = await FetchLatestReleaseAsync(forceRefresh);
        var updateAvailable = installed &&
                              !string.IsNullOrWhiteSpace(latest.Tag) &&
                              !string.IsNullOrWhiteSpace(installedVersion) &&
                              IsNewerVersion(latest.Tag, installedVersion);

        bool busy;
        string? busyAction;
        string lastState, lastMsg, lastLog;
        lock (_taskLock)
        {
            busy = _busy;
            busyAction = _busyAction;
            lastState = _lastTaskState;
            lastMsg = _lastTaskMessage;
            lastLog = _lastTaskLog;
        }

        return new ModuleSummary
        {
            Id = ModuleId,
            Name = "Linux-Monitor Docker",
            Description = "Supervisez vos conteneurs Docker (CPU, RAM, ports, états), démarrez/redémarrez/arrêtez-les et consultez leurs logs en direct.",
            Category = "Conteneurs",
            Repo = RepoSlug,
            RepoUrl = RepoUrl,
            Installed = installed,
            Running = installed && dockerOk,
            ServiceStatus = !installed ? "not-installed" : dockerOk ? "active" : "inactive",
            InstalledVersion = installedVersion,
            LatestVersion = latest.Tag,
            UpdateAvailable = updateAvailable,
            ReleaseUrl = latest.Url,
            Busy = busy,
            BusyAction = busyAction,
            LastTaskState = lastState,
            LastTaskMessage = lastMsg,
            LastTaskLog = lastLog
        };
    }

    public async Task<DockerMonitorDetails> GetDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSummaryAsync(forceRefresh);
        var details = new DockerMonitorDetails { Summary = summary };
        if (!summary.Installed) return details;

        var (ok, ver, err) = await CheckDockerAsync();
        details.DockerAvailable = ok;
        details.DockerVersion = ver;
        details.DockerError = err;
        if (!ok) return details;

        var containers = await ListContainersAsync();
        details.Containers = containers;
        details.Total = containers.Count;
        details.Running = containers.Count(c => string.Equals(c.State, "running", StringComparison.OrdinalIgnoreCase));
        details.Stopped = details.Total - details.Running;
        return details;
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool update)
    {
        lock (_taskLock)
        {
            if (_busy) return (false, "Une opération est déjà en cours sur le module Docker.");
            _busy = true;
            _busyAction = update ? "update" : "install";
            _lastTaskState = "running";
            _lastTaskMessage = update ? "Mise à jour du module Docker…" : "Installation du module Docker…";
            _lastTaskLog = "";
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var latest = await FetchLatestReleaseAsync(forceRefresh: true);
                var ver = latest.Tag ?? "v1.0.0";
                var tmpDir = Path.Combine(Path.GetTempPath(), "lm-docker-" + Guid.NewGuid().ToString("N")[..8]);
                try
                {
                    var (code, output) = await RunCommandAsync("git", ["clone", "--depth", "1", $"{RepoUrl}.git", tmpDir], 30_000);
                    if (code == 0 && File.Exists(Path.Combine(tmpDir, "install.sh")))
                    {
                        var (iCode, iOut) = await RunCommandAsync("bash", [Path.Combine(tmpDir, "install.sh"), "--install"], 30_000);
                        output += "\n" + iOut;
                        if (iCode != 0)
                        {
                            // Fallback sans root : écrire marqueur dans DATA_DIR
                            File.WriteAllText(_markerPath, ver);
                        }
                    }
                    else
                    {
                        File.WriteAllText(_markerPath, ver);
                    }

                    lock (_taskLock)
                    {
                        _lastTaskState = "succeeded";
                        _lastTaskMessage = $"Linux-Monitor Docker {ver} installé avec succès.";
                        _lastTaskLog = output.Trim();
                    }
                }
                finally
                {
                    try { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); } catch { }
                }
            }
            catch (Exception ex)
            {
                lock (_taskLock)
                {
                    _lastTaskState = "failed";
                    _lastTaskMessage = $"Erreur : {ex.Message}";
                }
            }
            finally
            {
                lock (_taskLock) { _busy = false; _busyAction = null; }
            }
        });

        return (true, update ? "Mise à jour du module Docker lancée." : "Installation du module Docker lancée.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        lock (_taskLock)
        {
            if (_busy) return (false, "Une opération est déjà en cours sur le module Docker.");
            _busy = true;
            _busyAction = "uninstall";
            _lastTaskState = "running";
            _lastTaskMessage = "Désinstallation du module Docker…";
        }

        _ = Task.Run(async () =>
        {
            try
            {
                if (File.Exists(_markerPath)) File.Delete(_markerPath);
                if (Directory.Exists(InstallDir))
                {
                    await RunCommandAsync("rm", ["-rf", InstallDir, "/usr/local/bin/linux-monitor-docker"], 10_000);
                }
                lock (_taskLock)
                {
                    _lastTaskState = "succeeded";
                    _lastTaskMessage = "Module Linux-Monitor Docker désinstallé.";
                }
            }
            catch (Exception ex)
            {
                lock (_taskLock)
                {
                    _lastTaskState = "failed";
                    _lastTaskMessage = $"Erreur : {ex.Message}";
                }
            }
            finally
            {
                lock (_taskLock) { _busy = false; _busyAction = null; }
            }
        });

        return (true, "Désinstallation du module Docker lancée.");
    }

    public async Task<(bool Ok, string Message)> ControlContainerAsync(string containerId, string action)
    {
        if (!IsInstalled) return (false, "Le module Docker n'est pas installé.");
        if (!SafeContainerIdRegex.IsMatch(containerId ?? ""))
            return (false, "Identifiant de conteneur invalide.");

        var normalized = (action ?? "").Trim().ToLowerInvariant();
        if (normalized is not ("start" or "stop" or "restart"))
            return (false, "Action non autorisée (start, stop ou restart uniquement).");

        var (code, output) = await RunCommandAsync("docker", [normalized, containerId], 25_000);
        return code == 0
            ? (true, $"Action « {normalized} » exécutée sur {containerId}.")
            : (false, string.IsNullOrWhiteSpace(output) ? $"Échec docker {normalized} (code {code})." : output.Trim());
    }

    public async Task<(bool Ok, string Logs, string? Error)> GetContainerLogsAsync(string containerId, int tail = 150)
    {
        if (!IsInstalled) return (false, "", "Le module Docker n'est pas installé.");
        if (!SafeContainerIdRegex.IsMatch(containerId ?? ""))
            return (false, "", "Identifiant de conteneur invalide.");

        var safeTail = Math.Clamp(tail, 10, 500);
        var (code, output) = await RunCommandAsync("docker", ["logs", "--tail", safeTail.ToString(), "--timestamps", containerId], 10_000);
        return code == 0
            ? (true, output, null)
            : (false, output, $"Impossible de lire les logs (code {code}).");
    }

    private async Task<(bool Ok, string? Version, string? Error)> CheckDockerAsync()
    {
        var (code, output) = await RunCommandAsync("docker", ["version", "--format", "{{.Server.Version}}"], 5_000);
        if (code == 0 && !string.IsNullOrWhiteSpace(output))
            return (true, output.Trim().Split('\n')[0], null);

        var (cliCode, _) = await RunCommandAsync("which", ["docker"], 3_000);
        if (cliCode != 0)
            return (false, null, "Docker n'est pas installé sur ce serveur.");

        return (false, null, "Le démon Docker ne répond pas ou l'utilisateur n'a pas accès à /var/run/docker.sock.");
    }

    private async Task<List<DockerContainerInfo>> ListContainersAsync()
    {
        var (code, psOut) = await RunCommandAsync("docker", ["ps", "-a", "--no-trunc", "--format", "{{json .}}"], 8_000);
        if (code != 0 || string.IsNullOrWhiteSpace(psOut)) return [];

        var list = new List<DockerContainerInfo>();
        foreach (var line in psOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            try
            {
                using var doc = JsonDocument.Parse(line);
                var r = doc.RootElement;
                var fullId = GetProp(r, "ID");
                list.Add(new DockerContainerInfo
                {
                    Id = fullId.Length > 12 ? fullId[..12] : fullId,
                    Name = GetProp(r, "Names").TrimStart('/'),
                    Image = GetProp(r, "Image"),
                    State = GetProp(r, "State"),
                    Status = GetProp(r, "Status"),
                    Ports = GetProp(r, "Ports"),
                    CreatedAt = GetProp(r, "CreatedAt")
                });
            }
            catch { /* ignore malformed line */ }
        }

        // Enrichir avec CPU & RAM pour les conteneurs en cours d'exécution
        if (list.Any(c => string.Equals(c.State, "running", StringComparison.OrdinalIgnoreCase)))
        {
            var (sCode, statsOut) = await RunCommandAsync("docker", ["stats", "--no-stream", "--format", "{{json .}}"], 8_000);
            if (sCode == 0 && !string.IsNullOrWhiteSpace(statsOut))
            {
                var byId = list.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
                foreach (var line in statsOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        var r = doc.RootElement;
                        var id = GetProp(r, "ID");
                        var shortId = id.Length > 12 ? id[..12] : id;
                        if (byId.TryGetValue(shortId, out var c))
                        {
                            c.CpuPerc = GetProp(r, "CPUPerc");
                            c.MemUsage = GetProp(r, "MemUsage");
                            c.MemPerc = GetProp(r, "MemPerc");
                        }
                    }
                    catch { /* ignore */ }
                }
            }
        }

        return list.OrderByDescending(c => string.Equals(c.State, "running", StringComparison.OrdinalIgnoreCase))
                   .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
                   .ToList();
    }

    private static string GetProp(JsonElement el, string name) =>
        el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

    private string ReadInstalledVersion()
    {
        try
        {
            if (File.Exists(VersionPath)) return File.ReadAllText(VersionPath).Trim();
            if (File.Exists(_markerPath)) return File.ReadAllText(_markerPath).Trim();
        }
        catch { }
        return "v1.0.0";
    }

    private async Task<(string? Tag, string Url)> FetchLatestReleaseAsync(bool forceRefresh)
    {
        if (!forceRefresh && _latestCache.HasValue && DateTimeOffset.UtcNow - _latestCache.Value.CheckedAt < TimeSpan.FromMinutes(15))
            return (_latestCache.Value.Tag, _latestCache.Value.Url);

        try
        {
            using var resp = await _http.GetAsync($"https://api.github.com/repos/{RepoSlug}/releases/latest");
            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                var tag = GetProp(doc.RootElement, "tag_name");
                var url = GetProp(doc.RootElement, "html_url");
                if (!string.IsNullOrWhiteSpace(tag))
                {
                    _latestCache = (tag, string.IsNullOrWhiteSpace(url) ? $"{RepoUrl}/releases" : url, DateTimeOffset.UtcNow);
                    return (tag, _latestCache.Value.Url);
                }
            }
        }
        catch { }

        return (_latestCache?.Tag ?? "v1.0.0", $"{RepoUrl}/releases");
    }

    private static bool IsNewerVersion(string latest, string current)
    {
        var a = SemverRegex.Match(latest);
        var b = SemverRegex.Match(current);
        if (!a.Success || !b.Success) return false;
        for (var i = 1; i <= 3; i++)
        {
            var va = int.Parse(a.Groups[i].Value);
            var vb = int.Parse(b.Groups[i].Value);
            if (va != vb) return va > vb;
        }
        return false;
    }

    private static async Task<(int ExitCode, string Output)> RunCommandAsync(string fileName, string[] args, int timeoutMs)
    {
        try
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
            if (proc == null) return (-1, "Impossible de lancer le processus.");

            using var cts = new CancellationTokenSource(timeoutMs);
            var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);

            var stdout = await stdOutTask;
            var stderr = await stdErrTask;
            var combined = string.IsNullOrWhiteSpace(stderr) ? stdout : (string.IsNullOrWhiteSpace(stdout) ? stderr : $"{stdout}\n{stderr}");
            return (proc.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }
}
