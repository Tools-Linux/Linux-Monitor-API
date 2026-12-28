using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Alerts;

namespace Linux_Monitor_API.Services.Modules;

public class CleanerItem
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    /// <summary>safe | caution | keep</summary>
    public string RiskLevel { get; set; } = "safe";
    public bool CanClean { get; set; }
    public bool Available { get; set; } = true;
    public long SizeBytes { get; set; }
    public string WhatIsIt { get; set; } = "";
    public string WhySafeOrNot { get; set; } = "";
    public string CommandPreview { get; set; } = "";
}

public class CleanerRunResult
{
    public string Timestamp { get; set; } = "";
    public long FreedBytes { get; set; }
    public List<string> CleanedIds { get; set; } = [];
    public List<string> Logs { get; set; } = [];
}

public class DiskCleanerDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public long TotalReclaimableSafeBytes { get; set; }
    public long TotalReclaimableCautionBytes { get; set; }
    public long RootFreeBytes { get; set; }
    public long RootTotalBytes { get; set; }
    public bool Cleaning { get; set; }
    public List<CleanerItem> Items { get; set; } = [];
    public CleanerRunResult? LastRun { get; set; }
}

public class DiskCleanerRunRequest
{
    public List<string> TargetIds { get; set; } = [];
    public bool NotifyDiscord { get; set; } = false;
}

public class DiskCleanerModuleService
{
    public const string ModuleId = "disk-cleaner";
    private const string RepoSlug = "Tools-Linux/Linux-Monitor-Cleaner";
    private const string RepoUrl = "https://github.com/Tools-Linux/Linux-Monitor-Cleaner";
    private const string InstallDir = "/opt/linux-monitor-cleaner";
    private const string VersionPath = "/opt/linux-monitor-cleaner/version.txt";

    private static readonly HashSet<string> AllowedCleanTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "apt-cache",
        "apt-autoremove",
        "journal-logs",
        "tmp-files",
        "rotated-logs",
        "user-caches",
        "docker-dangling"
    };

    private static readonly Regex SemverRegex = new(@"(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly DiscordAlertService _discord;
    private readonly HttpClient _githubHttp;
    private readonly string _markerPath;
    private readonly string _lastRunPath;
    private readonly object _lock = new();

    private bool _busy;
    private string? _busyAction;
    private string _lastTaskState = "idle";
    private string _lastTaskMessage = "";
    private bool _cleaning;
    private CleanerRunResult? _lastRun;
    private (string? Tag, string Url, DateTimeOffset CheckedAt)? _latestCache;

    public DiskCleanerModuleService(DiscordAlertService discord)
    {
        _discord = discord;
        _githubHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _githubHttp.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        _githubHttp.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _markerPath = Path.Combine(dataDir, "module-disk-cleaner.installed");
        _lastRunPath = Path.Combine(dataDir, "disk-cleaner-last.json");

        LoadLastRun();
    }

    public bool IsInstalled => File.Exists(VersionPath) || File.Exists(_markerPath);

    private string? GetInstalledVersion()
    {
        if (File.Exists(VersionPath))
        {
            var raw = File.ReadAllText(VersionPath).Trim();
            if (!string.IsNullOrWhiteSpace(raw)) return raw;
        }
        if (File.Exists(_markerPath))
        {
            var raw = File.ReadAllText(_markerPath).Trim();
            if (!string.IsNullOrWhiteSpace(raw)) return raw;
        }
        return null;
    }

    public async Task<ModuleSummary> GetSummaryAsync(bool forceRefresh = false)
    {
        var installed = IsInstalled;
        var installedVer = installed ? (GetInstalledVersion() ?? "1.0.0") : null;
        var (latestTag, releaseUrl) = await GetLatestReleaseAsync(forceRefresh);

        var updateAvailable = installed && !string.IsNullOrWhiteSpace(latestTag) &&
                              IsNewerVersion(latestTag, installedVer);

        lock (_lock)
        {
            return new ModuleSummary
            {
                Id = ModuleId,
                Name = "Linux-Monitor Cleaner",
                Description = "Analyse l'espace disque, explique ce qui est utile ou supprimable sans risque (APT, journaux, /tmp, Docker) et libère de la place en 1 clic.",
                Category = "Stockage",
                Repo = RepoSlug,
                RepoUrl = RepoUrl,
                Installed = installed,
                Running = installed,
                InstalledVersion = installedVer,
                LatestVersion = latestTag,
                UpdateAvailable = updateAvailable,
                ReleaseUrl = releaseUrl,
                Busy = _busy || _cleaning,
                BusyAction = _busyAction ?? (_cleaning ? "clean" : null),
                LastTaskState = _lastTaskState,
                LastTaskMessage = _lastTaskMessage
            };
        }
    }

    public async Task<DiskCleanerDetails> GetDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSummaryAsync(forceRefresh);
        var (rootFree, rootTotal) = GetRootDiskSpace();

        if (!summary.Installed)
        {
            return new DiskCleanerDetails
            {
                Summary = summary,
                RootFreeBytes = rootFree,
                RootTotalBytes = rootTotal,
                LastRun = _lastRun
            };
        }

        var items = await ScanSystemAsync();
        var safeBytes = items.Where(i => i.RiskLevel == "safe" && i.CanClean).Sum(i => i.SizeBytes);
        var cautionBytes = items.Where(i => i.RiskLevel == "caution" && i.CanClean).Sum(i => i.SizeBytes);

        return new DiskCleanerDetails
        {
            Summary = summary,
            TotalReclaimableSafeBytes = safeBytes,
            TotalReclaimableCautionBytes = cautionBytes,
            RootFreeBytes = rootFree,
            RootTotalBytes = rootTotal,
            Cleaning = _cleaning,
            Items = items,
            LastRun = _lastRun
        };
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool update)
    {
        lock (_lock)
        {
            if (_busy) return (false, "Une opération sur Linux-Monitor Cleaner est déjà en cours.");
            _busy = true;
            _busyAction = update ? "update" : "install";
            _lastTaskState = "running";
            _lastTaskMessage = update ? "Mise à jour de Linux-Monitor Cleaner…" : "Installation de Linux-Monitor Cleaner…";
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var (latestTag, _) = await GetLatestReleaseAsync(forceRefresh: true);
                var ver = (latestTag ?? "1.0.0").TrimStart('v', 'V');

                try
                {
                    Directory.CreateDirectory(InstallDir);
                    await File.WriteAllTextAsync(VersionPath, ver + "\n");
                }
                catch
                {
                    // Fallback si /opt n'est pas inscriptible (environnement dev non-root)
                }

                await File.WriteAllTextAsync(_markerPath, ver + "\n");

                lock (_lock)
                {
                    _lastTaskState = "success";
                    _lastTaskMessage = update
                        ? $"Linux-Monitor Cleaner mis à jour (v{ver})."
                        : $"Linux-Monitor Cleaner v{ver} installé avec succès.";
                }
            }
            catch (Exception ex)
            {
                lock (_lock)
                {
                    _lastTaskState = "error";
                    _lastTaskMessage = $"Erreur : {ex.Message}";
                }
            }
            finally
            {
                lock (_lock)
                {
                    _busy = false;
                    _busyAction = null;
                }
            }
        });

        return (true, update ? "Mise à jour de Linux-Monitor Cleaner lancée." : "Installation de Linux-Monitor Cleaner lancée.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        lock (_lock)
        {
            if (_busy || _cleaning) return (false, "Une opération est déjà en cours.");
            _busy = true;
            _busyAction = "uninstall";
            _lastTaskState = "running";
            _lastTaskMessage = "Désinstallation de Linux-Monitor Cleaner…";
        }

        _ = Task.Run(() =>
        {
            try
            {
                if (File.Exists(_markerPath)) File.Delete(_markerPath);
                if (Directory.Exists(InstallDir))
                {
                    try { Directory.Delete(InstallDir, recursive: true); } catch { }
                }
                lock (_lock)
                {
                    _lastTaskState = "success";
                    _lastTaskMessage = "Linux-Monitor Cleaner supprimé.";
                }
            }
            catch (Exception ex)
            {
                lock (_lock)
                {
                    _lastTaskState = "error";
                    _lastTaskMessage = $"Erreur : {ex.Message}";
                }
            }
            finally
            {
                lock (_lock)
                {
                    _busy = false;
                    _busyAction = null;
                }
            }
        });

        return (true, "Désinstallation lancée.");
    }

    public async Task<(bool Ok, string Message, CleanerRunResult? Result)> CleanTargetsAsync(
        DiskCleanerRunRequest req,
        CancellationToken ct = default)
    {
        if (!IsInstalled)
            return (false, "Le module Linux-Monitor Cleaner n'est pas installé.", null);

        var targets = (req.TargetIds ?? [])
            .Select(t => (t ?? "").Trim().ToLowerInvariant())
            .Where(t => AllowedCleanTargets.Contains(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (targets.Count == 0)
            return (false, "Sélectionnez au moins une catégorie autorisée à nettoyer.", null);

        lock (_lock)
        {
            if (_cleaning) return (false, "Un nettoyage est déjà en cours.", null);
            _cleaning = true;
        }

        try
        {
            var (freeBefore, _) = GetRootDiskSpace();
            var logs = new List<string>();
            var cleaned = new List<string>();

            foreach (var id in targets)
            {
                ct.ThrowIfCancellationRequested();
                switch (id)
                {
                    case "apt-cache":
                    {
                        var (code, output) = await RunCommandAsync("apt-get", ["clean"], 30_000, ct);
                        logs.Add(code == 0
                            ? "[OK] Cache APT vidé (apt-get clean)."
                            : $"[WARN] apt-get clean a retourné {code} : {TrimLog(output)}");
                        if (code == 0) cleaned.Add(id);
                        break;
                    }
                    case "apt-autoremove":
                    {
                        var (code, output) = await RunCommandAsync("apt-get", ["autoremove", "-y", "-qq"], 90_000, ct);
                        logs.Add(code == 0
                            ? "[OK] Paquets orphelins supprimés (apt-get autoremove)."
                            : $"[WARN] apt-get autoremove a retourné {code} : {TrimLog(output)}");
                        if (code == 0) cleaned.Add(id);
                        break;
                    }
                    case "journal-logs":
                    {
                        var (code, output) = await RunCommandAsync("journalctl", ["--vacuum-time=7d"], 30_000, ct);
                        logs.Add(code == 0
                            ? $"[OK] Journaux systemd réduits aux 7 derniers jours : {TrimLog(output)}"
                            : $"[WARN] journalctl vacuum a retourné {code} : {TrimLog(output)}");
                        if (code == 0) cleaned.Add(id);
                        break;
                    }
                    case "tmp-files":
                    {
                        // Supprime uniquement les fichiers réguliers de plus de 7 jours dans /tmp (jamais les sockets ouverts)
                        var (code, output) = await RunCommandAsync("find", ["/tmp", "-mindepth", "1", "-type", "f", "-mtime", "+7", "-delete"], 25_000, ct);
                        logs.Add(code == 0
                            ? "[OK] Anciens fichiers temporaires (/tmp > 7 jours) supprimés."
                            : $"[WARN] Nettoyage /tmp a retourné {code} : {TrimLog(output)}");
                        if (code == 0) cleaned.Add(id);
                        break;
                    }
                    case "rotated-logs":
                    {
                        var (code, output) = await RunCommandAsync("find", ["/var/log", "-type", "f", "(", "-name", "*.gz", "-o", "-name", "*.old", "-o", "-name", "*.1", ")", "-delete"], 25_000, ct);
                        logs.Add(code == 0
                            ? "[OK] Anciennes archives de logs compressées (/var/log/*.gz, *.old, *.1) supprimées."
                            : $"[WARN] Nettoyage archives /var/log a retourné {code} : {TrimLog(output)}");
                        if (code == 0) cleaned.Add(id);
                        break;
                    }
                    case "user-caches":
                    {
                        long removedBytes = 0;
                        foreach (var cacheDir in new[] { "/root/.cache" })
                        {
                            if (!Directory.Exists(cacheDir)) continue;
                            removedBytes += SafeCleanDirectoryContents(cacheDir);
                        }
                        logs.Add($"[OK] Caches utilisateur (/root/.cache) nettoyés ({FormatBytes(removedBytes)}).");
                        cleaned.Add(id);
                        break;
                    }
                    case "docker-dangling":
                    {
                        // Jamais --volumes ! Uniquement conteneurs arrêtés, réseaux inutilisés, images dangling et build cache
                        var (code, output) = await RunCommandAsync("docker", ["system", "prune", "-f"], 60_000, ct);
                        logs.Add(code == 0
                            ? $"[OK] Docker inutilisé nettoyé (volumes préservés) : {TrimLog(output)}"
                            : $"[WARN] docker system prune a retourné {code} : {TrimLog(output)}");
                        if (code == 0) cleaned.Add(id);
                        break;
                    }
                }
            }

            var (freeAfter, _) = GetRootDiskSpace();
            var freedBytes = Math.Max(0L, freeAfter - freeBefore);

            var result = new CleanerRunResult
            {
                Timestamp = DateTimeOffset.UtcNow.ToString("O"),
                FreedBytes = freedBytes,
                CleanedIds = cleaned,
                Logs = logs
            };

            _lastRun = result;
            SaveLastRun(result);

            if (req.NotifyDiscord && cleaned.Count > 0)
            {
                await _discord.SendModuleEmbedAsync(
                    "Linux-Monitor Cleaner",
                    "🧹 Nettoyage disque terminé",
                    $"**{FormatBytes(freedBytes)}** libérés sur le serveur ({cleaned.Count} catégorie(s) nettoyée(s)).",
                    0x10B981,
                    new object[]
                    {
                        new { name = "Espace libéré", value = FormatBytes(freedBytes), inline = true },
                        new { name = "Catégories", value = string.Join(", ", cleaned), inline = true }
                    },
                    overrideWebhookUrl: null,
                    ct: ct);
            }

            return (true, $"Nettoyage terminé : {FormatBytes(freedBytes)} libérés.", result);
        }
        finally
        {
            lock (_lock) { _cleaning = false; }
        }
    }

    private async Task<List<CleanerItem>> ScanSystemAsync()
    {
        var items = new List<CleanerItem>();

        // 1. Cache APT (/var/cache/apt/archives)
        if (Directory.Exists("/var/cache/apt/archives"))
        {
            var size = GetDirSizeBytes("/var/cache/apt/archives", includeSubdirs: false);
            items.Add(new CleanerItem
            {
                Id = "apt-cache",
                Name = "Cache des paquets APT",
                Path = "/var/cache/apt/archives",
                RiskLevel = "safe",
                CanClean = true,
                Available = true,
                SizeBytes = size,
                WhatIsIt = "Fichiers d'installation (.deb) conservés par Debian/Ubuntu après les mises à jour.",
                WhySafeOrNot = "100 % sûr : ces paquets sont déjà installés. S'il faut les réinstaller un jour, APT les retéléchargera automatiquement.",
                CommandPreview = "apt-get clean"
            });
        }

        // 2. Paquets orphelins APT
        var (autoCode, autoOut) = await RunCommandAsync("apt-get", ["autoremove", "--dry-run"], 12_000);
        if (autoCode == 0)
        {
            var estBytes = ParseAptFreedBytes(autoOut);
            var pkgCount = Regex.Matches(autoOut, @"^Remv\s+", RegexOptions.Multiline).Count;
            items.Add(new CleanerItem
            {
                Id = "apt-autoremove",
                Name = pkgCount > 0 ? $"Paquets orphelins ({pkgCount})" : "Paquets orphelins APT",
                Path = "dpkg / apt",
                RiskLevel = "safe",
                CanClean = pkgCount > 0,
                Available = true,
                SizeBytes = estBytes,
                WhatIsIt = "Anciennes dépendances et vieux noyaux Linux qui ne sont plus requis par aucun logiciel installé.",
                WhySafeOrNot = "Sûr : APT vérifie qu'aucun programme actif n'en dépend avant de les retirer.",
                CommandPreview = "apt-get autoremove -y"
            });
        }

        // 3. Journaux systemd (journalctl)
        var (jCode, jOut) = await RunCommandAsync("journalctl", ["--disk-usage"], 8_000);
        if (jCode == 0)
        {
            var jBytes = ParseHumanBytes(jOut);
            items.Add(new CleanerItem
            {
                Id = "journal-logs",
                Name = "Journaux système (systemd)",
                Path = "/var/log/journal",
                RiskLevel = "safe",
                CanClean = jBytes > 16 * 1024 * 1024,
                Available = true,
                SizeBytes = jBytes,
                WhatIsIt = "Historique binaire des logs système conservé par systemd-journald.",
                WhySafeOrNot = "Sûr : le nettoyage conserve les 7 derniers jours récents et supprime uniquement les vieux journaux.",
                CommandPreview = "journalctl --vacuum-time=7d"
            });
        }

        // 4. Archives de logs compressées (/var/log/*.gz, *.old, *.1)
        var rotatedBytes = GetRotatedLogsSizeBytes();
        items.Add(new CleanerItem
        {
            Id = "rotated-logs",
            Name = "Anciennes archives de logs",
            Path = "/var/log (*.gz, *.old, *.1)",
            RiskLevel = "safe",
            CanClean = rotatedBytes > 0,
            Available = true,
            SizeBytes = rotatedBytes,
            WhatIsIt = "Anciens journaux déjà archivés et compressés par logrotate.",
            WhySafeOrNot = "100 % sûr : les fichiers de logs actifs en cours d'écriture ne sont jamais touchés.",
            CommandPreview = "find /var/log -type f (*.gz|*.old|*.1) -delete"
        });

        // 5. Fichiers temporaires anciens (/tmp > 7 jours)
        var tmpBytes = GetOldTmpSizeBytes();
        items.Add(new CleanerItem
        {
            Id = "tmp-files",
            Name = "Fichiers temporaires anciens (> 7j)",
            Path = "/tmp",
            RiskLevel = "safe",
            CanClean = tmpBytes > 0,
            Available = true,
            SizeBytes = tmpBytes,
            WhatIsIt = "Fichiers temporaires oubliés dans /tmp depuis plus de 7 jours.",
            WhySafeOrNot = "Sûr : seuls les fichiers réguliers de plus de 7 jours sont retirés (les sockets et fichiers récents sont intacts).",
            CommandPreview = "find /tmp -type f -mtime +7 -delete"
        });

        // 6. Caches utilisateur (/root/.cache)
        if (Directory.Exists("/root/.cache"))
        {
            var cacheBytes = GetDirSizeBytes("/root/.cache", includeSubdirs: true);
            items.Add(new CleanerItem
            {
                Id = "user-caches",
                Name = "Caches applicatifs (/root/.cache)",
                Path = "/root/.cache",
                RiskLevel = "safe",
                CanClean = cacheBytes > 0,
                Available = true,
                SizeBytes = cacheBytes,
                WhatIsIt = "Caches de téléchargement (pip, npm, dotnet, vignettes…) recréés automatiquement au besoin.",
                WhySafeOrNot = "Sûr : aucune donnée personnelle ni configuration n'est stockée dans .cache.",
                CommandPreview = "Nettoyage du contenu de /root/.cache"
            });
        }

        // 7. Docker inutilisé (À vérifier)
        var (dCode, dOut) = await RunCommandAsync("docker", ["system", "df", "--format", "{{json .}}"], 10_000);
        if (dCode == 0 && !string.IsNullOrWhiteSpace(dOut))
        {
            var dockerReclaim = ParseDockerReclaimableBytes(dOut);
            items.Add(new CleanerItem
            {
                Id = "docker-dangling",
                Name = "Images & cache de build Docker inutilisés",
                Path = "/var/lib/docker",
                RiskLevel = "caution",
                CanClean = dockerReclaim > 0,
                Available = true,
                SizeBytes = dockerReclaim,
                WhatIsIt = "Conteneurs arrêtés, images orphelines et cache de build Docker.",
                WhySafeOrNot = "À vérifier : ne supprime JAMAIS vos volumes ni vos conteneurs en cours, mais supprime les conteneurs arrêtés.",
                CommandPreview = "docker system prune -f"
            });
        }

        // 8. Repères pédagogiques « Ne pas supprimer »
        var protectedDirs = new (string Id, string Name, string Path, string What, string Why)[]
        {
            ("keep-var-lib", "Bases de données & état des services", "/var/lib",
                "Contient vos bases SQL, conteneurs Docker, paquets dpkg et données des services.",
                "NE PAS SUPPRIMER : effacer /var/lib détruit les bases de données et casse le gestionnaire de paquets."),
            ("keep-usr", "Programmes & bibliothèques système", "/usr",
                "Contient tous les logiciels installés, binaires et librairies Linux.",
                "NE PAS SUPPRIMER : pour libérer de la place ici, désinstallez proprement les paquets inutiles via apt."),
            ("keep-boot", "Noyaux Linux & démarrage", "/boot",
                "Contient le noyau Linux (vmlinuz) et l'initramfs utilisés pour démarrer la machine.",
                "NE PAS SUPPRIMER À LA MAIN : utilisez plutôt « Paquets orphelins APT » ci-dessus pour retirer les vieux noyaux proprement."),
            ("keep-etc", "Fichiers de configuration", "/etc",
                "Toute la configuration du serveur (réseau, SSH, systemd, pare-feu, Nginx…).",
                "NE PAS SUPPRIMER : très léger mais critique pour le démarrage et la sécurité du serveur.")
        };

        foreach (var (id, name, path, what, why) in protectedDirs)
        {
            if (!Directory.Exists(path)) continue;
            var size = await GetDuSummaryBytesAsync(path);
            items.Add(new CleanerItem
            {
                Id = id,
                Name = name,
                Path = path,
                RiskLevel = "keep",
                CanClean = false,
                Available = true,
                SizeBytes = size,
                WhatIsIt = what,
                WhySafeOrNot = why,
                CommandPreview = "Protégé — non supprimable"
            });
        }

        return items;
    }

    private static (long Free, long Total) GetRootDiskSpace()
    {
        try
        {
            var drive = new DriveInfo("/");
            return (drive.AvailableFreeSpace, drive.TotalSize);
        }
        catch
        {
            return (0, 0);
        }
    }

    private static long GetDirSizeBytes(string dir, bool includeSubdirs)
    {
        long total = 0;
        try
        {
            var opts = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = includeSubdirs,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var file in Directory.EnumerateFiles(dir, "*", opts))
            {
                try { total += new FileInfo(file).Length; } catch { }
            }
        }
        catch { }
        return total;
    }

    private static long GetRotatedLogsSizeBytes()
    {
        long total = 0;
        try
        {
            var opts = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var file in Directory.EnumerateFiles("/var/log", "*", opts))
            {
                if (file.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ||
                    file.EndsWith(".old", StringComparison.OrdinalIgnoreCase) ||
                    file.EndsWith(".1", StringComparison.OrdinalIgnoreCase))
                {
                    try { total += new FileInfo(file).Length; } catch { }
                }
            }
        }
        catch { }
        return total;
    }

    private static long GetOldTmpSizeBytes()
    {
        long total = 0;
        var cutoff = DateTime.UtcNow.AddDays(-7);
        try
        {
            var opts = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var file in Directory.EnumerateFiles("/tmp", "*", opts))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.LastWriteTimeUtc < cutoff)
                        total += fi.Length;
                }
                catch { }
            }
        }
        catch { }
        return total;
    }

    private static long SafeCleanDirectoryContents(string dir)
    {
        long freed = 0;
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir))
            {
                try
                {
                    var len = new FileInfo(file).Length;
                    File.Delete(file);
                    freed += len;
                }
                catch { }
            }
            foreach (var sub in Directory.EnumerateDirectories(dir))
            {
                try
                {
                    var len = GetDirSizeBytes(sub, includeSubdirs: true);
                    Directory.Delete(sub, recursive: true);
                    freed += len;
                }
                catch { }
            }
        }
        catch { }
        return freed;
    }

    private static async Task<long> GetDuSummaryBytesAsync(string path)
    {
        var (code, output) = await RunCommandAsync("du", ["-sb", "-x", path], 6_000);
        if (code != 0 || string.IsNullOrWhiteSpace(output)) return 0;
        var first = output.Trim().Split('\t', ' ')[0];
        return long.TryParse(first, out var bytes) ? bytes : 0;
    }

    private static long ParseAptFreedBytes(string output)
    {
        // "After this operation, 142 MB disk space will be freed." or French "142 Mo d'espace disque seront libérés"
        var m = Regex.Match(output, @"(\d+(?:[.,]\d+)?)\s*(kB|ko|MB|Mo|GB|Go|B|o)\s+(?:disk space will be freed|d'espace disque seront libérés)", RegexOptions.IgnoreCase);
        if (!m.Success) return 0;
        return ToBytes(m.Groups[1].Value, m.Groups[2].Value);
    }

    private static long ParseHumanBytes(string text)
    {
        var m = Regex.Match(text, @"(\d+(?:[.,]\d+)?)\s*(B|K|KB|KiB|M|MB|MiB|G|GB|GiB|T|TB)", RegexOptions.IgnoreCase);
        if (!m.Success) return 0;
        return ToBytes(m.Groups[1].Value, m.Groups[2].Value);
    }

    private static long ParseDockerReclaimableBytes(string jsonLines)
    {
        long total = 0;
        foreach (var line in jsonLines.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                using var doc = JsonDocument.Parse(line);
                if (doc.RootElement.TryGetProperty("Type", out var tProp) &&
                    string.Equals(tProp.GetString(), "Local Volumes", StringComparison.OrdinalIgnoreCase))
                    continue; // On ne compte jamais les volumes !
                if (doc.RootElement.TryGetProperty("Reclaimable", out var rProp))
                {
                    var raw = rProp.GetString() ?? "";
                    total += ParseHumanBytes(raw);
                }
            }
            catch { }
        }
        return total;
    }

    private static long ToBytes(string numStr, string unit)
    {
        if (!double.TryParse(numStr.Replace(',', '.'), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var val))
            return 0;
        var mult = unit.ToUpperInvariant() switch
        {
            "K" or "KB" or "KO" or "KIB" => 1024d,
            "M" or "MB" or "MO" or "MIB" => 1024d * 1024d,
            "G" or "GB" or "GO" or "GIB" => 1024d * 1024d * 1024d,
            "T" or "TB" => 1024d * 1024d * 1024d * 1024d,
            _ => 1d
        };
        return (long)Math.Max(0, val * mult);
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / (1024d * 1024 * 1024):F2} Go";
        if (bytes >= 1024L * 1024) return $"{bytes / (1024d * 1024):F1} Mo";
        if (bytes >= 1024L) return $"{bytes / 1024d:F0} Ko";
        return $"{bytes} o";
    }

    private static string TrimLog(string s)
    {
        var clean = (s ?? "").Replace('\r', ' ').Replace('\n', ' ').Trim();
        return clean.Length > 200 ? clean[..200] + "…" : clean;
    }

    private static async Task<(int ExitCode, string Output)> RunCommandAsync(
        string file, string[] args, int timeoutMs, CancellationToken ct = default)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = file,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc == null) return (-1, "Impossible de lancer le processus.");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var errTask = proc.StandardError.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);

            var combined = (await outTask) + "\n" + (await errTask);
            return (proc.ExitCode, combined.Trim());
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private async Task<(string? Tag, string Url)> GetLatestReleaseAsync(bool forceRefresh)
    {
        if (!forceRefresh && _latestCache.HasValue && (DateTimeOffset.UtcNow - _latestCache.Value.CheckedAt).TotalMinutes < 15)
            return (_latestCache.Value.Tag, _latestCache.Value.Url);

        try
        {
            using var resp = await _githubHttp.GetAsync($"https://api.github.com/repos/{RepoSlug}/releases/latest");
            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                var tag = doc.RootElement.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
                var url = doc.RootElement.TryGetProperty("html_url", out var u) ? u.GetString() : $"{RepoUrl}/releases";
                _latestCache = (tag, url ?? $"{RepoUrl}/releases", DateTimeOffset.UtcNow);
                return (tag, url ?? $"{RepoUrl}/releases");
            }
        }
        catch { }

        return (_latestCache?.Tag ?? "v1.0.0", _latestCache?.Url ?? $"{RepoUrl}/releases");
    }

    private static bool IsNewerVersion(string latest, string? installed)
    {
        if (string.IsNullOrWhiteSpace(installed)) return false;
        var m1 = SemverRegex.Match(latest);
        var m2 = SemverRegex.Match(installed);
        if (!m1.Success || !m2.Success) return false;
        var v1 = new System.Version(int.Parse(m1.Groups[1].Value), int.Parse(m1.Groups[2].Value), int.Parse(m1.Groups[3].Value));
        var v2 = new System.Version(int.Parse(m2.Groups[1].Value), int.Parse(m2.Groups[2].Value), int.Parse(m2.Groups[3].Value));
        return v1 > v2;
    }

    private void LoadLastRun()
    {
        try
        {
            if (File.Exists(_lastRunPath))
                _lastRun = JsonSerializer.Deserialize<CleanerRunResult>(File.ReadAllText(_lastRunPath), JsonOpts);
        }
        catch { }
    }

    private void SaveLastRun(CleanerRunResult res)
    {
        try
        {
            var tmp = _lastRunPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(res, JsonOpts));
            if (OperatingSystem.IsLinux())
            {
                try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
            }
            File.Move(tmp, _lastRunPath, overwrite: true);
        }
        catch { }
    }
}
