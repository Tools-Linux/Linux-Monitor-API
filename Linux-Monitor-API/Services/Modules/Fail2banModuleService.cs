using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Alerts;

namespace Linux_Monitor_API.Services.Modules;

public class Fail2banJailInfo
{
    public string Name { get; set; } = "";
    public int CurrentlyFailed { get; set; }
    public int TotalFailed { get; set; }
    public int CurrentlyBanned { get; set; }
    public int TotalBanned { get; set; }
    public List<string> BannedIps { get; set; } = [];
}

public class Fail2banConfig
{
    public bool NotifyOnBan { get; set; } = true;
    public string DiscordWebhookUrl { get; set; } = "";
}

public class Fail2banIpActionRequest
{
    public string Jail { get; set; } = "sshd";
    public string Ip { get; set; } = "";
}

public class Fail2banDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public Fail2banConfig Config { get; set; } = new();
    public bool Fail2banInstalled { get; set; }
    public bool Fail2banActive { get; set; }
    public int TotalBanned { get; set; }
    public List<Fail2banJailInfo> Jails { get; set; } = [];
    public bool UfwInstalled { get; set; }
    public bool UfwActive { get; set; }
    public List<string> UfwRules { get; set; } = [];
    public string? LastError { get; set; }
}

public class Fail2banModuleService : BackgroundService
{
    public const string ModuleId = "fail2ban";
    private const string RepoSlug = "Tools-Linux/Linux-Monitor-Fail2ban";
    private const string RepoUrl = "https://github.com/Tools-Linux/Linux-Monitor-Fail2ban";
    private const string InstallDir = "/opt/linux-monitor-fail2ban";
    private const string VersionPath = "/opt/linux-monitor-fail2ban/version.txt";

    private static readonly Regex SemverRegex = new(@"(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);
    private static readonly Regex SafeJailRegex = new(@"^[a-zA-Z0-9_.-]{1,48}$", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly DiscordAlertService _discord;
    private readonly HttpClient _githubHttp;
    private readonly string _markerPath;
    private readonly string _configPath;
    private readonly object _lock = new();

    private Fail2banConfig _config = new();
    private bool _busy;
    private string? _busyAction;
    private string _lastTaskState = "idle";
    private string _lastTaskMessage = "";
    private (string? Tag, string Url, DateTimeOffset CheckedAt)? _latestCache;

    // Suivi des IP déjà connues pour n'alerter que sur les nouveaux bans
    private bool _seededBans;
    private readonly HashSet<string> _knownBans = new(StringComparer.OrdinalIgnoreCase);

    public Fail2banModuleService(DiscordAlertService discord)
    {
        _discord = discord;
        _githubHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _githubHttp.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        _githubHttp.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _markerPath = Path.Combine(dataDir, "module-fail2ban.installed");
        _configPath = Path.Combine(dataDir, "fail2ban-config.json");
        LoadConfig();
    }

    public bool IsInstalled => File.Exists(VersionPath) || File.Exists(_markerPath);

    public async Task<ModuleSummary> GetSummaryAsync(bool forceRefresh = false)
    {
        var installed = IsInstalled;
        var installedVersion = installed ? ReadInstalledVersion() : null;
        var latest = await FetchLatestReleaseAsync(forceRefresh);
        var updateAvailable = installed &&
                              !string.IsNullOrWhiteSpace(latest.Tag) &&
                              !string.IsNullOrWhiteSpace(installedVersion) &&
                              IsNewerVersion(latest.Tag, installedVersion);

        var active = installed && await IsFail2banActiveAsync();

        bool busy;
        string? busyAction;
        string lastState, lastMsg;
        lock (_lock)
        {
            busy = _busy;
            busyAction = _busyAction;
            lastState = _lastTaskState;
            lastMsg = _lastTaskMessage;
        }

        return new ModuleSummary
        {
            Id = ModuleId,
            Name = "Linux-Monitor Fail2ban",
            Description = "Surveillez Fail2ban en temps réel, débannissez une IP en un clic, consultez les règles UFW et recevez des alertes multi-canaux.",
            Category = "Sécurité",
            Repo = RepoSlug,
            RepoUrl = RepoUrl,
            Installed = installed,
            Running = active,
            ServiceStatus = !installed ? "not-installed" : active ? "active" : "inactive",
            InstalledVersion = installedVersion,
            LatestVersion = latest.Tag,
            UpdateAvailable = updateAvailable,
            ReleaseUrl = latest.Url,
            Busy = busy,
            BusyAction = busyAction,
            LastTaskState = lastState,
            LastTaskMessage = lastMsg
        };
    }

    public async Task<Fail2banDetails> GetDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSummaryAsync(forceRefresh);
        var f2bInstalled = CommandExists("fail2ban-client");
        var f2bActive = f2bInstalled && await IsFail2banActiveAsync();
        string? lastError = null;
        var jails = new List<Fail2banJailInfo>();

        if (f2bInstalled && f2bActive)
        {
            try
            {
                jails = await ReadJailsAsync();
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        var (ufwInstalled, ufwActive, ufwRules) = await ReadUfwStatusAsync();

        Fail2banConfig cfgCopy;
        lock (_lock)
        {
            cfgCopy = new Fail2banConfig
            {
                NotifyOnBan = _config.NotifyOnBan,
                DiscordWebhookUrl = _config.DiscordWebhookUrl
            };
        }

        return new Fail2banDetails
        {
            Summary = summary,
            Config = cfgCopy,
            Fail2banInstalled = f2bInstalled,
            Fail2banActive = f2bActive,
            TotalBanned = jails.Sum(j => j.CurrentlyBanned),
            Jails = jails,
            UfwInstalled = ufwInstalled,
            UfwActive = ufwActive,
            UfwRules = ufwRules,
            LastError = lastError
        };
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool update)
    {
        lock (_lock)
        {
            if (_busy) return (false, "Une opération est déjà en cours sur Fail2ban.");
            _busy = true;
            _busyAction = update ? "update" : "install";
            _lastTaskState = "running";
            _lastTaskMessage = update ? "Mise à jour de Linux-Monitor Fail2ban…" : "Installation de Linux-Monitor Fail2ban…";
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var latest = await FetchLatestReleaseAsync(forceRefresh: true);
                var ver = latest.Tag ?? "v1.0.0";

                // Installer fail2ban via apt si absent
                if (OperatingSystem.IsLinux() && !CommandExists("fail2ban-client") && CommandExists("apt-get"))
                {
                    await RunCmdAsync("apt-get", ["update", "-qq"], timeoutSec: 60);
                    await RunCmdAsync("apt-get", ["install", "-y", "-qq", "fail2ban"], timeoutSec: 120);
                    await RunCmdAsync("systemctl", ["enable", "--now", "fail2ban"], timeoutSec: 15);
                }

                File.WriteAllText(_markerPath, ver);
                lock (_lock)
                {
                    _lastTaskState = "succeeded";
                    _lastTaskMessage = $"Linux-Monitor Fail2ban {ver} installé.";
                }
            }
            catch (Exception ex)
            {
                lock (_lock)
                {
                    _lastTaskState = "failed";
                    _lastTaskMessage = $"Erreur : {ex.Message}";
                }
            }
            finally
            {
                lock (_lock) { _busy = false; _busyAction = null; }
            }
        });

        return (true, update ? "Mise à jour de Fail2ban lancée." : "Installation de Fail2ban lancée.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        lock (_lock)
        {
            if (_busy) return (false, "Une opération est déjà en cours sur Fail2ban.");
            _busy = true;
            _busyAction = "uninstall";
        }

        try
        {
            if (File.Exists(_markerPath)) File.Delete(_markerPath);
            if (Directory.Exists(InstallDir)) Directory.Delete(InstallDir, true);
            lock (_lock)
            {
                _lastTaskState = "succeeded";
                _lastTaskMessage = "Module Fail2ban désinstallé (le service système fail2ban est conservé).";
            }
            return (true, "Module Linux-Monitor Fail2ban désinstallé.");
        }
        catch (Exception ex)
        {
            return (false, $"Erreur : {ex.Message}");
        }
        finally
        {
            lock (_lock) { _busy = false; _busyAction = null; }
        }
    }

    public (bool Ok, string Message, Fail2banConfig Config) UpdateConfig(Fail2banConfig req)
    {
        var webhook = (req.DiscordWebhookUrl ?? "").Trim();
        if (!string.IsNullOrEmpty(webhook) && !DiscordAlertService.IsValidDiscordWebhookUrl(webhook))
            return (false, "URL de webhook Discord invalide.", _config);

        lock (_lock)
        {
            _config.NotifyOnBan = req.NotifyOnBan;
            _config.DiscordWebhookUrl = webhook;
            SaveConfigLocked();
            return (true, "Configuration Fail2ban enregistrée.", new Fail2banConfig
            {
                NotifyOnBan = _config.NotifyOnBan,
                DiscordWebhookUrl = _config.DiscordWebhookUrl
            });
        }
    }

    public async Task<(bool Ok, string Message)> BanIpAsync(string jail, string ip, CancellationToken ct = default)
    {
        jail = (jail ?? "").Trim();
        ip = (ip ?? "").Trim();
        if (!SafeJailRegex.IsMatch(jail))
            return (false, "Nom de jail invalide.");
        if (!IPAddress.TryParse(ip, out _))
            return (false, "Adresse IP invalide.");
        if (!CommandExists("fail2ban-client"))
            return (false, "fail2ban-client n'est pas installé sur ce serveur.");

        var (exit, _, err) = await RunCmdAsync("fail2ban-client", ["set", jail, "banip", ip], timeoutSec: 10, ct);
        if (exit != 0)
            return (false, string.IsNullOrWhiteSpace(err) ? $"Échec du bannissement (code {exit})." : err.Trim());

        lock (_lock) { _knownBans.Add($"{jail}|{ip}"); }

        if (_config.NotifyOnBan)
        {
            await _discord.SendModuleEmbedAsync(
                "Fail2ban",
                $"🛡️ IP bannie manuellement — {ip}",
                $"L'adresse **`{ip}`** a été bannie dans la jail **`{jail}`** sur **{Environment.MachineName}**.",
                0xEF4444,
                [
                    new { name = "IP", value = $"`{ip}`", inline = true },
                    new { name = "Jail", value = $"`{jail}`", inline = true },
                    new { name = "Origine", value = "Action manuelle panel", inline = true }
                ],
                _config.DiscordWebhookUrl,
                ct);
        }

        return (true, $"IP {ip} bannie dans la jail {jail}.");
    }

    public async Task<(bool Ok, string Message)> UnbanIpAsync(string jail, string ip, CancellationToken ct = default)
    {
        jail = (jail ?? "").Trim();
        ip = (ip ?? "").Trim();
        if (!SafeJailRegex.IsMatch(jail))
            return (false, "Nom de jail invalide.");
        if (!IPAddress.TryParse(ip, out _))
            return (false, "Adresse IP invalide.");
        if (!CommandExists("fail2ban-client"))
            return (false, "fail2ban-client n'est pas installé sur ce serveur.");

        var (exit, _, err) = await RunCmdAsync("fail2ban-client", ["set", jail, "unbanip", ip], timeoutSec: 10, ct);
        if (exit != 0)
            return (false, string.IsNullOrWhiteSpace(err) ? $"Échec du débannissement (code {exit})." : err.Trim());

        lock (_lock) { _knownBans.Remove($"{jail}|{ip}"); }
        return (true, $"IP {ip} débannie de la jail {jail}.");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(20));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (IsInstalled && CommandExists("fail2ban-client"))
                {
                    var jails = await ReadJailsAsync(stoppingToken);
                    var currentSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var newBans = new List<(string Jail, string Ip)>();

                    foreach (var j in jails)
                    {
                        foreach (var ip in j.BannedIps)
                        {
                            var key = $"{j.Name}|{ip}";
                            currentSet.Add(key);
                            if (_seededBans && !_knownBans.Contains(key))
                                newBans.Add((j.Name, ip));
                        }
                    }

                    lock (_lock)
                    {
                        _knownBans.Clear();
                        foreach (var k in currentSet) _knownBans.Add(k);
                        _seededBans = true;
                    }

                    bool notify;
                    string webhook;
                    lock (_lock)
                    {
                        notify = _config.NotifyOnBan;
                        webhook = _config.DiscordWebhookUrl;
                    }

                    if (notify && newBans.Count > 0)
                    {
                        foreach (var (jail, ip) in newBans.Take(5))
                        {
                            await _discord.SendModuleEmbedAsync(
                                "Fail2ban",
                                $"🚨 Nouvelle IP bannie — {ip}",
                                $"Fail2ban a bloqué **`{ip}`** dans la jail **`{jail}`** sur **{Environment.MachineName}**.",
                                0xEF4444,
                                [
                                    new { name = "Adresse IP", value = $"`{ip}`", inline = true },
                                    new { name = "Jail", value = $"`{jail}`", inline = true },
                                    new { name = "Serveur", value = $"`{Environment.MachineName}`", inline = true }
                                ],
                                webhook,
                                stoppingToken);
                        }
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch { /* non-blocking */ }

            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken)) break;
            }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task<List<Fail2banJailInfo>> ReadJailsAsync(CancellationToken ct = default)
    {
        var result = new List<Fail2banJailInfo>();
        var (exit, output, _) = await RunCmdAsync("fail2ban-client", ["status"], timeoutSec: 6, ct);
        if (exit != 0 || string.IsNullOrWhiteSpace(output)) return result;

        var jailNames = new List<string>();
        foreach (var line in output.Split('\n'))
        {
            var idx = line.IndexOf("Jail list:", StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                var raw = line[(idx + "Jail list:".Length)..].Trim();
                foreach (var part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (SafeJailRegex.IsMatch(part))
                        jailNames.Add(part);
                }
            }
        }

        foreach (var jail in jailNames)
        {
            var (jExit, jOut, _) = await RunCmdAsync("fail2ban-client", ["status", jail], timeoutSec: 6, ct);
            if (jExit != 0 || string.IsNullOrWhiteSpace(jOut)) continue;

            var info = new Fail2banJailInfo { Name = jail };
            foreach (var rawLine in jOut.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.Contains("Currently failed:", StringComparison.OrdinalIgnoreCase))
                    info.CurrentlyFailed = ParseTrailingInt(line);
                else if (line.Contains("Total failed:", StringComparison.OrdinalIgnoreCase))
                    info.TotalFailed = ParseTrailingInt(line);
                else if (line.Contains("Currently banned:", StringComparison.OrdinalIgnoreCase))
                    info.CurrentlyBanned = ParseTrailingInt(line);
                else if (line.Contains("Total banned:", StringComparison.OrdinalIgnoreCase))
                    info.TotalBanned = ParseTrailingInt(line);
                else if (line.Contains("Banned IP list:", StringComparison.OrdinalIgnoreCase))
                {
                    var idx = line.IndexOf("Banned IP list:", StringComparison.OrdinalIgnoreCase);
                    var rawIps = line[(idx + "Banned IP list:".Length)..].Trim();
                    foreach (var tok in rawIps.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        if (IPAddress.TryParse(tok, out _))
                            info.BannedIps.Add(tok);
                    }
                }
            }
            result.Add(info);
        }

        return result;
    }

    private static async Task<(bool Installed, bool Active, List<string> Rules)> ReadUfwStatusAsync()
    {
        if (!CommandExists("ufw")) return (false, false, []);
        var (exit, output, _) = await RunCmdAsync("ufw", ["status", "numbered"], timeoutSec: 5);
        if (exit != 0 || string.IsNullOrWhiteSpace(output)) return (true, false, []);

        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var active = lines.Any(l => l.StartsWith("Status: active", StringComparison.OrdinalIgnoreCase));
        var rules = lines
            .Where(l => l.StartsWith('[') && l.Contains(']'))
            .Take(30)
            .ToList();
        return (true, active, rules);
    }

    private static async Task<bool> IsFail2banActiveAsync()
    {
        var (exit, output, _) = await RunCmdAsync("systemctl", ["is-active", "fail2ban"], timeoutSec: 4);
        if (exit == 0 && output.Trim().Equals("active", StringComparison.OrdinalIgnoreCase))
            return true;
        var (pExit, _, _) = await RunCmdAsync("fail2ban-client", ["ping"], timeoutSec: 4);
        return pExit == 0;
    }

    private static int ParseTrailingInt(string line)
    {
        var idx = line.LastIndexOf(':');
        if (idx < 0) return 0;
        return int.TryParse(line[(idx + 1)..].Trim(), out var v) ? v : 0;
    }

    private static bool CommandExists(string name)
    {
        if (!OperatingSystem.IsLinux()) return false;
        foreach (var dir in new[] { "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin" })
        {
            if (File.Exists(Path.Combine(dir, name))) return true;
        }
        return false;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunCmdAsync(
        string fileName,
        string[] args,
        int timeoutSec = 10,
        CancellationToken ct = default)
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
            if (proc == null) return (-1, "", "Impossible de démarrer le processus.");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(timeoutSec));

            var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var errTask = proc.StandardError.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);
            return (proc.ExitCode, await outTask, await errTask);
        }
        catch (Exception ex)
        {
            return (-1, "", ex.Message);
        }
    }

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
            using var resp = await _githubHttp.GetAsync($"https://api.github.com/repos/{RepoSlug}/releases/latest");
            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                var tag = doc.RootElement.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
                var url = doc.RootElement.TryGetProperty("html_url", out var u) ? u.GetString() : null;
                if (!string.IsNullOrWhiteSpace(tag))
                {
                    _latestCache = (tag, string.IsNullOrWhiteSpace(url) ? $"{RepoUrl}/releases" : url!, DateTimeOffset.UtcNow);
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

    private void LoadConfig()
    {
        try
        {
            if (File.Exists(_configPath))
                _config = JsonSerializer.Deserialize<Fail2banConfig>(File.ReadAllText(_configPath), JsonOpts) ?? new();
        }
        catch { _config = new(); }
    }

    private void SaveConfigLocked()
    {
        var tmp = _configPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_config, JsonOpts));
        if (OperatingSystem.IsLinux())
        {
            try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
            catch { }
        }
        File.Move(tmp, _configPath, overwrite: true);
    }
}
