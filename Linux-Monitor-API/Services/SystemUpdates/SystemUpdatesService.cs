using System.Diagnostics;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;

namespace Linux_Monitor_API.Services.SystemUpdates;

public class UpgradablePackage
{
    public string Name { get; set; } = "";
    public string Suite { get; set; } = "";
    public string NewVersion { get; set; } = "";
    public string CurrentVersion { get; set; } = "";
    public bool IsSecurity { get; set; }
}

public class SystemUpdatesSnapshot
{
    public bool Supported { get; set; }
    public int TotalCount { get; set; }
    public int SecurityCount { get; set; }
    public string CheckedAt { get; set; } = "";
    public List<UpgradablePackage> Packages { get; set; } = [];
    public bool Busy { get; set; }
    public string Status { get; set; } = "idle";
    public string Message { get; set; } = "";
    public string Log { get; set; } = "";
    public bool UpgradeAllowed { get; set; }
}

/// <summary>
/// Surveillance des paquets Linux (apt) et mise à jour sécurisée depuis le panel.
/// </summary>
public class SystemUpdatesService
{
    private static readonly Regex AptListRegex = new(
        @"^(?<name>[^\s/]+)/(?<suite>\S+)\s+(?<newver>\S+)\s+\S+\s+\[upgradable from:\s*(?<curver>[^\]]+)\]",
        RegexOptions.Compiled);

    private readonly AuditService _audit;
    private readonly AuthService _auth;
    private readonly string _logPath;
    private readonly object _stateLock = new();
    private readonly SemaphoreSlim _checkLock = new(1, 1);

    private bool _busy;
    private string _status = "idle";
    private string _message = "";
    private SystemUpdatesSnapshot? _cache;
    private DateTimeOffset _lastChecked = DateTimeOffset.MinValue;
    private DateTimeOffset _lastForceRefresh = DateTimeOffset.MinValue;

    public SystemUpdatesService(AuditService audit, AuthService auth)
    {
        _audit = audit;
        _auth = auth;

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        AuthService.TrySetRestrictiveDirPermissions(dataDir);
        _logPath = Path.Combine(dataDir, "apt-upgrade.log");
    }

    public bool IsSupported() => File.Exists("/usr/bin/apt-get") && File.Exists("/usr/bin/apt");

    public async Task<SystemUpdatesSnapshot> GetUpdatesAsync(bool forceRefresh = false)
    {
        if (!IsSupported())
        {
            return new SystemUpdatesSnapshot
            {
                Supported = false,
                CheckedAt = DateTimeOffset.UtcNow.ToString("O"),
                Status = "unsupported",
                Message = "Gestionnaire apt non disponible sur ce système.",
                UpgradeAllowed = false
            };
        }

        await _checkLock.WaitAsync();
        try
        {
            var now = DateTimeOffset.UtcNow;
            var cacheValid = _cache != null && (now - _lastChecked) < TimeSpan.FromMinutes(30);

            if (!forceRefresh && cacheValid)
                return EnrichWithTaskState(_cache!);

            if (forceRefresh && (now - _lastForceRefresh) >= TimeSpan.FromSeconds(15))
            {
                _lastForceRefresh = now;
                await RunCommandAsync("/usr/bin/apt-get", ["update", "-qq"], TimeSpan.FromSeconds(60));
            }

            var (_, stdout, _) = await RunCommandAsync("/usr/bin/apt", ["list", "--upgradable"], TimeSpan.FromSeconds(30));
            var packages = ParseUpgradablePackages(stdout);

            _cache = new SystemUpdatesSnapshot
            {
                Supported = true,
                TotalCount = packages.Count,
                SecurityCount = packages.Count(p => p.IsSecurity),
                CheckedAt = DateTimeOffset.UtcNow.ToString("O"),
                Packages = packages
            };
            _lastChecked = DateTimeOffset.UtcNow;

            return EnrichWithTaskState(_cache);
        }
        finally
        {
            _checkLock.Release();
        }
    }

    public SystemUpdatesSnapshot GetStatusSnapshot()
    {
        var baseSnap = _cache ?? new SystemUpdatesSnapshot
        {
            Supported = IsSupported(),
            CheckedAt = _lastChecked == DateTimeOffset.MinValue ? "" : _lastChecked.ToString("O")
        };
        return EnrichWithTaskState(baseSnap);
    }

    public (bool Ok, int StatusCode, string Message) TriggerUpgrade(string actor, string ip)
    {
        if (!IsSupported())
            return (false, 400, "apt-get n'est pas disponible sur ce système.");

        // Sécurité renforcée : refuser apt upgrade si l'authentification du panel n'est pas activée
        if (!_auth.IsEnabled)
        {
            _audit.Log("system", "warn", "apt_upgrade_blocked", actor, ip,
                "Tentative de lancement d'apt upgrade bloquée : la page de connexion doit être activée.", success: false);
            return (false, 403, "Sécurité : activez d'abord la page de connexion dans Paramètres avant de lancer apt upgrade depuis le panel.");
        }

        lock (_stateLock)
        {
            if (_busy)
                return (false, 409, "Une mise à jour système apt upgrade est déjà en cours.");

            _busy = true;
            _status = "running";
            _message = "Mise à jour des paquets système en cours (apt upgrade)...";
        }

        try
        {
            File.WriteAllText(_logPath,
                $"[{DateTimeOffset.UtcNow:O}] Démarrage de apt upgrade par {actor} ({ip})...\n");
            AuthService.TrySetRestrictiveFilePermissions(_logPath);
        }
        catch { }

        _audit.Log("system", "warn", "apt_upgrade_started", actor, ip,
            "Lancement de la mise à jour système Linux (apt-get upgrade -y).", success: true);

        _ = Task.Run(async () =>
        {
            try
            {
                AppendLog("=== Étape 1/2 : apt-get update ===");
                var (code1, out1, err1) = await RunCommandAsync(
                    "/usr/bin/apt-get",
                    ["update", "-q"],
                    TimeSpan.FromMinutes(3));
                AppendOutput(out1, err1);

                if (code1 != 0)
                {
                    FinishUpgrade("failed", $"apt-get update a échoué (code {code1}).", actor, ip, false);
                    return;
                }

                AppendLog("=== Étape 2/2 : apt-get upgrade -y (non-interactif) ===");
                var (code2, out2, err2) = await RunCommandAsync(
                    "/usr/bin/apt-get",
                    [
                        "upgrade",
                        "-y",
                        "-o", "Dpkg::Options::=--force-confdef",
                        "-o", "Dpkg::Options::=--force-confold"
                    ],
                    TimeSpan.FromMinutes(15));
                AppendOutput(out2, err2);

                if (code2 != 0)
                {
                    FinishUpgrade("failed", $"apt-get upgrade a échoué (code {code2}).", actor, ip, false);
                    return;
                }

                AppendLog("=== Mise à jour terminée avec succès ===");
                _lastChecked = DateTimeOffset.MinValue;
                await GetUpdatesAsync(forceRefresh: false);
                FinishUpgrade("success", "Mise à jour système Linux terminée avec succès.", actor, ip, true);
            }
            catch (Exception ex)
            {
                AppendLog($"[ERREUR] {ex.Message}");
                FinishUpgrade("failed", $"Erreur pendant apt upgrade : {ex.Message}", actor, ip, false);
            }
        });

        return (true, 200, "Mise à jour système Linux (apt upgrade) lancée en arrière-plan.");
    }

    private void FinishUpgrade(string status, string message, string actor, string ip, bool ok)
    {
        lock (_stateLock)
        {
            _busy = false;
            _status = status;
            _message = message;
        }

        _audit.Log("system", ok ? "info" : "critical", "apt_upgrade_finished", actor, ip, message, ok);
    }

    private SystemUpdatesSnapshot EnrichWithTaskState(SystemUpdatesSnapshot src)
    {
        lock (_stateLock)
        {
            return new SystemUpdatesSnapshot
            {
                Supported = src.Supported,
                TotalCount = src.TotalCount,
                SecurityCount = src.SecurityCount,
                CheckedAt = src.CheckedAt,
                Packages = src.Packages,
                Busy = _busy,
                Status = _status,
                Message = _message,
                Log = ReadLogTail(),
                UpgradeAllowed = _auth.IsEnabled
            };
        }
    }

    private void AppendOutput(string stdout, string stderr)
    {
        if (!string.IsNullOrWhiteSpace(stdout)) AppendLog(stdout.TrimEnd());
        if (!string.IsNullOrWhiteSpace(stderr)) AppendLog(stderr.TrimEnd());
    }

    private void AppendLog(string line)
    {
        try
        {
            File.AppendAllText(_logPath, line + "\n");
            AuthService.TrySetRestrictiveFilePermissions(_logPath);
        }
        catch { }
    }

    private string ReadLogTail()
    {
        try
        {
            if (!File.Exists(_logPath)) return "";
            var lines = File.ReadLines(_logPath).TakeLast(120);
            return string.Join("\n", lines);
        }
        catch
        {
            return "";
        }
    }

    private static List<UpgradablePackage> ParseUpgradablePackages(string stdout)
    {
        var list = new List<UpgradablePackage>();
        foreach (var raw in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("Listing", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("En train", StringComparison.OrdinalIgnoreCase))
                continue;

            var m = AptListRegex.Match(line);
            if (!m.Success) continue;

            var suite = m.Groups["suite"].Value;
            list.Add(new UpgradablePackage
            {
                Name = m.Groups["name"].Value,
                Suite = suite,
                NewVersion = m.Groups["newver"].Value,
                CurrentVersion = m.Groups["curver"].Value.Trim(),
                IsSecurity = suite.Contains("security", StringComparison.OrdinalIgnoreCase)
            });
        }

        return list
            .OrderByDescending(p => p.IsSecurity)
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunCommandAsync(
        string fileName,
        IEnumerable<string> args,
        TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.Environment["DEBIAN_FRONTEND"] = "noninteractive";
        psi.Environment["LC_ALL"] = "C";
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi);
        if (proc == null) return (-1, "", "Impossible de démarrer le processus.");

        var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var errTask = proc.StandardError.ReadToEndAsync(cts.Token);

        try
        {
            await proc.WaitForExitAsync(cts.Token);
            return (proc.ExitCode, await outTask, await errTask);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, "", "Délai d'exécution dépassé.");
        }
    }
}
