using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Disk;

namespace Linux_Monitor_API.Services.Disk;

public class DiskServices
{
    private static readonly Regex SafeBlockDevice = new(@"^/dev/[a-zA-Z0-9_-]+$", RegexOptions.Compiled);
    private static readonly HashSet<string> VirtualDirs = new(StringComparer.Ordinal) { "/proc", "/sys", "/dev", "/run" };

    private static readonly HashSet<string> IgnoredFsTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "tmpfs", "devtmpfs", "squashfs", "proc", "sysfs", "cgroup", "cgroup2",
        "devpts", "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs",
        "pstore", "bpf", "autofs", "ramfs", "nsfs", "fusectl", "configfs"
    };

    private readonly object _ioLock = new();
    private Dictionary<string, (ulong ReadSectors, ulong WriteSectors)> _prevDiskStats = new();
    private DateTimeOffset _prevDiskStatsTime = DateTimeOffset.MinValue;
    
    private readonly ConcurrentDictionary<string, (DateTimeOffset CheckedAt, SmartHealthResult Result)> _smartCache = new();

    private sealed record SmartHealthResult(bool Reliable, int? HealthPercent, double? TempC, string? Status, string Source, string? Note);

    public Task<DiskSnapshot> Get()
    {
        var snapshot = BuildSnapshot();
        return Task.FromResult(snapshot);
    }

    private DiskSnapshot BuildSnapshot()
    {
        var ioRates = ReadDiskIoRates();
        var lsblkModels = ReadLsblkModels();
        var mounts = ReadDfMounts();

        var snapshot = new DiskSnapshot();
        var seenSources = new HashSet<string>(StringComparer.Ordinal);
        var seenBacking = new HashSet<(long Size, long Avail)>();

        var orderedMounts = mounts
            .OrderByDescending(m => m.Mount == "/")
            .ThenByDescending(m => m.Source.StartsWith("/dev/", StringComparison.Ordinal))
            .ToList();

        foreach (var m in orderedMounts)
        {
            if (IgnoredFsTypes.Contains(m.FsType))
                continue;

            if (m.SizeBytes <= 0)
                continue;

            if (m.Mount.StartsWith("/etc/", StringComparison.Ordinal) || m.Mount.StartsWith("/proc", StringComparison.Ordinal) || m.Mount.StartsWith("/sys", StringComparison.Ordinal) || m.Mount.StartsWith("/dev", StringComparison.Ordinal)) 
                continue;

            var dedupeKey = m.Source == "overlay" ? $"overlay:{m.Mount}" : m.Source;
            if (!seenSources.Add(dedupeKey))
                continue;

            if (!seenBacking.Add((m.SizeBytes, m.AvailBytes)))
                continue;

            var devShortName = Path.GetFileName(m.Source);
            var baseDev = StripPartitionSuffix(devShortName);

            var sizeGb = Math.Round(m.SizeBytes / 1024d / 1024d / 1024d, 2);
            var usedGb = Math.Round(m.UsedBytes / 1024d / 1024d / 1024d, 2);
            var freeGb = Math.Round(m.AvailBytes / 1024d / 1024d / 1024d, 2);
            var usagePct = sizeGb > 0 ? Math.Round((usedGb / sizeGb) * 100.0, 1) : 0;

            string model = "Volume Linux";
            if (m.Source == "overlay")
                model = lsblkModels.Values.FirstOrDefault() ?? "Container Root Storage";
            else if (lsblkModels.TryGetValue(devShortName, out var exactModel))
                model = exactModel;
            else if (lsblkModels.TryGetValue(baseDev, out var parentModel))
                model = parentModel;

            double readMBps = 0;
            double writeMBps = 0;
            if (ioRates.TryGetValue(devShortName, out var rate) ||
                ioRates.TryGetValue(baseDev, out rate))
            {
                readMBps = rate.ReadMBps;
                writeMBps = rate.WriteMBps;
            }
            else if (m.Source == "overlay" && ioRates.Count > 0)
            {
                var primary = ioRates.FirstOrDefault(kv =>
                    !kv.Key.StartsWith("loop", StringComparison.Ordinal) &&
                    !kv.Key.StartsWith("sr", StringComparison.Ordinal));
                if (!string.IsNullOrEmpty(primary.Key))
                {
                    readMBps = primary.Value.ReadMBps;
                    writeMBps = primary.Value.WriteMBps;
                }
            }
            
            var smartDevice = m.Source.StartsWith("/dev/", StringComparison.Ordinal)
                ? $"/dev/{baseDev}"
                : null;
            var smart = GetDiskHealth(smartDevice, usagePct);

            var healthPercent = smart.HealthPercent ?? EstimateHealthFromUsage(usagePct);
            var healthStatus = smart.Status ?? (healthPercent < 50 || usagePct >= 90
                ? "critical"
                : healthPercent < 80 || usagePct >= 80
                    ? "warn"
                    : "ok");

            snapshot.Disks.Add(new DiskInfo
            {
                Device = m.Source,
                Model = model,
                Mount = m.Mount,
                FsType = m.FsType,
                SizeGB = sizeGb,
                UsedGB = usedGb,
                FreeGB = freeGb,
                Usage = usagePct,
                TempC = smart.TempC,
                ReadMBps = Math.Round(readMBps, 2),
                WriteMBps = Math.Round(writeMBps, 2),
                Health = healthStatus,
                HealthPercent = Math.Clamp(healthPercent, 0, 100),
                HealthReliable = smart.Reliable,
                HealthSource = smart.Source,
                HealthNote = smart.Note
            });
        }

        if (snapshot.Disks.Count == 0 && mounts.Count > 0)
        {
            var root = mounts.Any(m => m.Mount == "/")
                ? mounts.First(m => m.Mount == "/")
                : mounts[0];
            var sizeGb = Math.Round(root.SizeBytes / 1024d / 1024d / 1024d, 2);
            var usedGb = Math.Round(root.UsedBytes / 1024d / 1024d / 1024d, 2);
            var freeGb = Math.Round(root.AvailBytes / 1024d / 1024d / 1024d, 2);
            var usagePct = sizeGb > 0 ? Math.Round((usedGb / sizeGb) * 100.0, 1) : 0;
            var est = EstimateHealthFromUsage(usagePct);

            snapshot.Disks.Add(new DiskInfo
            {
                Device = root.Source,
                Model = "Root Volume",
                Mount = root.Mount,
                FsType = root.FsType,
                SizeGB = sizeGb,
                UsedGB = usedGb,
                FreeGB = freeGb,
                Usage = usagePct,
                Health = usagePct >= 90 ? "critical" : usagePct >= 80 ? "warn" : "ok",
                HealthPercent = est,
                HealthReliable = false,
                HealthSource = "estimation",
                HealthNote = "Données S.M.A.R.T. indisponibles : pourcentage estimé, non fiable à 100 %."
            });
        }

        snapshot.PhysicalDisks = ReadPhysicalDisks(ioRates);
        snapshot.TotalGb = Math.Round(snapshot.Disks.Sum(x => x.SizeGB), 2);
        snapshot.UsedGb = Math.Round(snapshot.Disks.Sum(x => x.UsedGB), 2);
        snapshot.FreeGb = Math.Round(snapshot.Disks.Sum(x => x.FreeGB), 2);
        snapshot.Usage = snapshot.TotalGb == 0
            ? 0
            : Math.Round((snapshot.UsedGb / snapshot.TotalGb) * 100.0, 1);

        return snapshot;
    }

    private SmartHealthResult GetDiskHealth(string? devicePath, double usagePct)
    {
        if (string.IsNullOrWhiteSpace(devicePath))
        {
            return new SmartHealthResult(
                Reliable: false,
                HealthPercent: EstimateHealthFromUsage(usagePct),
                TempC: null,
                Status: null,
                Source: "estimation",
                Note: "Volume virtuel/conteneur sans accès S.M.A.R.T. matériel — valeur estimée, non fiable à 100 %.");
        }

        var now = DateTimeOffset.UtcNow;
        if (_smartCache.TryGetValue(devicePath, out var cached) &&
            (now - cached.CheckedAt) < TimeSpan.FromMinutes(5))
        {
            return cached.Result.Reliable
                ? cached.Result
                : cached.Result with { HealthPercent = EstimateHealthFromUsage(usagePct) };
        }

        var probe = ProbeSmartCtl(devicePath, usagePct);
        _smartCache[devicePath] = (now, probe);
        return probe;
    }

    private static SmartHealthResult ProbeSmartCtl(string devicePath, double usagePct)
    {
        try
        {
            if (!SafeBlockDevice.IsMatch(devicePath))
                throw new ArgumentException("Invalid block device path.");

            var output = RunArgs("smartctl", ["-j", "-H", "-A", devicePath]);
            if (!string.IsNullOrWhiteSpace(output))
            {
                using var doc = JsonDocument.Parse(output);
                var root = doc.RootElement;

                bool? smartPassed = null;
                if (root.TryGetProperty("smart_status", out var statusObj) &&
                    statusObj.TryGetProperty("passed", out var passedProp) &&
                    (passedProp.ValueKind == JsonValueKind.True || passedProp.ValueKind == JsonValueKind.False))
                {
                    smartPassed = passedProp.GetBoolean();
                }

                double? tempC = null;
                if (root.TryGetProperty("temperature", out var tempObj) &&
                    tempObj.TryGetProperty("current", out var curTemp) &&
                    curTemp.TryGetDouble(out var tVal) && tVal > 0 && tVal < 120)
                {
                    tempC = Math.Round(tVal, 1);
                }
                
                if (root.TryGetProperty("nvme_smart_health_information_log", out var nvmeLog) &&
                    nvmeLog.TryGetProperty("percentage_used", out var pctUsed) &&
                    pctUsed.TryGetInt32(out var usedLife))
                {
                    var healthPct = Math.Clamp(100 - usedLife, 0, 100);
                    if (smartPassed == false) healthPct = Math.Min(healthPct, 20);
                    var st = healthPct < 50 ? "critical" : healthPct < 80 ? "warn" : "ok";
                    return new SmartHealthResult(true, healthPct, tempC, st, "smartctl", null);
                }
                
                if (root.TryGetProperty("ata_smart_attributes", out var ataObj) &&
                    ataObj.TryGetProperty("table", out var table) &&
                    table.ValueKind == JsonValueKind.Array)
                {
                    int? wearRemaining = null;
                    int badSectors = 0;

                    foreach (var attr in table.EnumerateArray())
                    {
                        var attrName = attr.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                        var attrVal = attr.TryGetProperty("value", out var v) && v.TryGetInt32(out var iv) ? iv : -1;
                        var rawVal = attr.TryGetProperty("raw", out var r) &&
                                     r.TryGetProperty("value", out var rv) &&
                                     rv.TryGetInt32(out var rInt)
                            ? rInt
                            : 0;

                        if (attrName is "Media_Wearout_Indicator" or "Wear_Leveling_Count" or "Percent_Lifetime_Remain" or "SSD_Life_Left" or "Remaining_Lifetime_Perc"
                            && attrVal is >= 0 and <= 100)
                        {
                            wearRemaining = attrVal;
                        }
                        else if (attrName is "Reallocated_Sector_Ct" or "Current_Pending_Sector" or "Offline_Uncorrectable" && rawVal > 0)
                        {
                            badSectors += rawVal;
                        }
                    }

                    if (wearRemaining.HasValue)
                    {
                        var healthPct = Math.Clamp(wearRemaining.Value - Math.Min(badSectors * 5, 50), 0, 100);
                        if (smartPassed == false) healthPct = Math.Min(healthPct, 20);
                        var st = healthPct < 50 ? "critical" : healthPct < 80 ? "warn" : "ok";
                        return new SmartHealthResult(true, healthPct, tempC, st, "smartctl", null);
                    }

                    if (smartPassed.HasValue)
                    {
                        var healthPct = smartPassed.Value
                            ? Math.Clamp(100 - Math.Min(badSectors * 5, 60), 20, 100)
                            : 15;
                        var st = healthPct < 50 ? "critical" : healthPct < 80 ? "warn" : "ok";
                        return new SmartHealthResult(true, healthPct, tempC, st, "smartctl", null);
                    }
                }

                if (smartPassed.HasValue)
                {
                    var healthPct = smartPassed.Value ? 100 : 15;
                    var st = smartPassed.Value ? "ok" : "critical";
                    return new SmartHealthResult(true, healthPct, tempC, st, "smartctl", null);
                }
            }
        }
        catch { }

        return new SmartHealthResult(
            Reliable: false,
            HealthPercent: EstimateHealthFromUsage(usagePct),
            TempC: null,
            Status: null,
            Source: "estimation",
            Note: "Données S.M.A.R.T. indisponibles (smartctl absent, disque virtuel ou permissions insuffisantes) — valeur estimée, non fiable à 100 %.");
    }
    
    private List<PhysicalDiskInfo> ReadPhysicalDisks(Dictionary<string, (double ReadMBps, double WriteMBps)> ioRates)
    {
        var disks = new List<PhysicalDiskInfo>();
        try
        {
            var json = Run("lsblk", "-J -b -d -o NAME,MODEL,SIZE,TYPE");
            if (string.IsNullOrWhiteSpace(json)) return disks;

            using var doc = JsonDocument.Parse(json);
            foreach (var dev in doc.RootElement.GetProperty("blockdevices").EnumerateArray())
            {
                var name = dev.GetProperty("name").GetString() ?? "";
                if (dev.GetProperty("type").GetString() != "disk") continue;
                
                if (Regex.IsMatch(name, @"^(zd|zram|nbd|rbd)\d")) continue;

                if (!long.TryParse(dev.GetProperty("size").ToString(), out var size) || size <= 0)
                    continue;

                var model = dev.GetProperty("model").GetString()?.Trim();
                var smart = GetDiskHealth($"/dev/{name}", 0);
                ioRates.TryGetValue(name, out var io);

                disks.Add(new PhysicalDiskInfo
                {
                    Device = $"/dev/{name}",
                    Model = string.IsNullOrEmpty(model) ? "Modèle inconnu" : model,
                    SizeGB = Math.Round(size / 1024d / 1024d / 1024d, 2),
                    TempC = smart.TempC,
                    ReadMBps = Math.Round(io.ReadMBps, 2),
                    WriteMBps = Math.Round(io.WriteMBps, 2),
                    Health = smart.Reliable ? smart.Status ?? "unknown" : "unknown",
                    HealthPercent = smart.Reliable ? smart.HealthPercent : null
                });
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Erreur disques physiques : {ex.Message}");
        }

        return disks;
    }

    private static int EstimateHealthFromUsage(double usagePct)
    {
        if (usagePct <= 75) return 98;
        if (usagePct <= 85) return 88;
        if (usagePct <= 92) return 72;
        if (usagePct <= 97) return 55;
        return 35;
    }

    private Dictionary<string, (double ReadMBps, double WriteMBps)> ReadDiskIoRates()
    {
        var rates = new Dictionary<string, (double, double)>();
        try
        {
            if (!File.Exists("/proc/diskstats")) return rates;

            var now = DateTimeOffset.UtcNow;
            var current = new Dictionary<string, (ulong ReadSectors, ulong WriteSectors)>();

            foreach (var line in File.ReadLines("/proc/diskstats"))
            {
                var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 10) continue;

                var name = p[2];
                if (ulong.TryParse(p[5], CultureInfo.InvariantCulture, out var readSectors) &&
                    ulong.TryParse(p[9], CultureInfo.InvariantCulture, out var writeSectors))
                {
                    current[name] = (readSectors, writeSectors);
                }
            }

            lock (_ioLock)
            {
                if (_prevDiskStatsTime != DateTimeOffset.MinValue)
                {
                    var dt = (now - _prevDiskStatsTime).TotalSeconds;
                    if (dt > 0.05)
                    {
                        foreach (var (name, stat) in current)
                        {
                            if (_prevDiskStats.TryGetValue(name, out var prev))
                            {
                                var dRead = stat.ReadSectors >= prev.ReadSectors ? stat.ReadSectors - prev.ReadSectors : 0;
                                var dWrite = stat.WriteSectors >= prev.WriteSectors ? stat.WriteSectors - prev.WriteSectors : 0;

                                var readMBps = (dRead * 512.0) / (1024.0 * 1024.0) / dt;
                                var writeMBps = (dWrite * 512.0) / (1024.0 * 1024.0) / dt;
                                rates[name] = (readMBps, writeMBps);
                            }
                        }
                    }
                }

                _prevDiskStats = current;
                _prevDiskStatsTime = now;
            }
        }
        catch { }

        return rates;
    }

    private static Dictionary<string, string> ReadLsblkModels()
    {
        var models = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            var json = Run("lsblk", "-J -b -o NAME,MODEL,VENDOR,TYPE");
            if (string.IsNullOrWhiteSpace(json))
            {
                Console.Error.WriteLine("lsblk n'a rien renvoyé (absent ou en erreur).");
                return models;
            }

            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("blockdevices", out var devices))
                foreach (var dev in devices.EnumerateArray())
                    AddModel(dev, null, models);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Erreur lsblk : {ex.Message}");
        }

        return models;
    }
    
    private static void AddModel(JsonElement dev, string? parentModel, Dictionary<string, string> models)
    {
        static string? Get(JsonElement e, string prop) =>
            e.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String &&
            !string.IsNullOrWhiteSpace(v.GetString())
                ? v.GetString()!.Trim()
                : null;

        var name = Get(dev, "name");
        var model = Get(dev, "model") ?? parentModel ?? Get(dev, "vendor");

        if (model == null && Get(dev, "type") == "disk")
            model = $"Disque virtuel ({name})";

        if (name != null && model != null)
            models[name] = model;

        if (dev.TryGetProperty("children", out var children) && children.ValueKind == JsonValueKind.Array)
            foreach (var child in children.EnumerateArray())
                AddModel(child, model, models);
    }
    
    private static List<(string Source, string FsType, long SizeBytes, long UsedBytes, long AvailBytes, string Mount)> ReadDfMounts()
    {
        var list = new List<(string, string, long, long, long, string)>();
        try
        {
            var output = Run("df", "-B1 --output=source,fstype,size,used,avail,target");
            foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1))
            {
                var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 6) continue;

                if (long.TryParse(cols[2], CultureInfo.InvariantCulture, out var size) &&
                    long.TryParse(cols[3], CultureInfo.InvariantCulture, out var used) &&
                    long.TryParse(cols[4], CultureInfo.InvariantCulture, out var avail))
                {
                    var mount = string.Join(' ', cols.Skip(5));
                    list.Add((cols[0], cols[1], size, used, avail, mount));
                }
            }
        }
        catch { }

        return list;
    }

    private static string StripPartitionSuffix(string name)
    {
        if (string.IsNullOrEmpty(name)) return name;
        var pIdx = name.LastIndexOf('p');
        if (name.StartsWith("nvme", StringComparison.Ordinal) && pIdx > 0 && name[(pIdx + 1)..].All(char.IsDigit))
            return name[..pIdx];
        return name.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9');
    }

    public async Task<(bool Ok, string? Error, DiskFoldersSnapshot? Data)> GetLargestFoldersAsync(
        string? requestedPath,
        int limit = 15)
    {
        limit = Math.Clamp(limit, 5, 100);

        var rawPath = string.IsNullOrWhiteSpace(requestedPath) ? "/" : requestedPath.Trim();
        if (rawPath.Contains('\0') || !rawPath.StartsWith('/'))
            return (false, "Chemin invalide : un chemin absolu est requis.", null);

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(rawPath);
        }
        catch
        {
            return (false, "Chemin de dossier invalide.", null);
        }

        if (!Directory.Exists(fullPath))
            return (false, $"Le dossier « {fullPath} » n'existe pas.", null);

        if (VirtualDirs.Contains(fullPath))
            return (false, $"Le répertoire système virtuel « {fullPath} » ne peut pas être analysé.", null);

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "du",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-x");
            psi.ArgumentList.Add("--all");
            psi.ArgumentList.Add("-B1");
            psi.ArgumentList.Add("--max-depth=1");
            if (fullPath == "/")
            {
                psi.ArgumentList.Add("--exclude=/proc");
                psi.ArgumentList.Add("--exclude=/sys");
                psi.ArgumentList.Add("--exclude=/dev");
                psi.ArgumentList.Add("--exclude=/run");
            }
            psi.ArgumentList.Add(fullPath);

            using var proc = Process.Start(psi);
            if (proc == null)
                return (false, "Impossible d'exécuter l'analyseur d'espace (du).", null);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var errTask = proc.StandardError.ReadToEndAsync(cts.Token);

            var timedOut = false;
            try
            {
                await proc.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                timedOut = true;
                try { proc.Kill(entireProcessTree: true); } catch { }
            }

            string stdout = "";
            try { stdout = await outTask; } catch { }
            try { _ = await errTask; } catch { }

            var normalizedTarget = fullPath.Length > 1 ? fullPath.TrimEnd('/') : "/";
            long totalBytes = 0;
            var entries = new List<(string Path, long Bytes)>();

            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var tabIdx = line.IndexOf('\t');
                if (tabIdx <= 0) continue;

                var sizeStr = line[..tabIdx].Trim();
                var entryPath = line[(tabIdx + 1)..].Trim();
                if (!long.TryParse(sizeStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var bytes))
                    continue;

                var normEntry = entryPath.Length > 1 ? entryPath.TrimEnd('/') : "/";
                if (string.Equals(normEntry, normalizedTarget, StringComparison.Ordinal))
                {
                    totalBytes = bytes;
                    continue;
                }

                if (VirtualDirs.Contains(normEntry))
                    continue;

                entries.Add((normEntry, bytes));
            }

            if (totalBytes <= 0)
                totalBytes = entries.Sum(e => e.Bytes);

            var ordered = entries
                .OrderByDescending(e => Directory.Exists(e.Path))
                .ThenByDescending(e => e.Bytes)
                .Take(limit)
                .Select(e => new DiskFolderEntry
                {
                    Name = Path.GetFileName(e.Path) is { Length: > 0 } name ? name : e.Path,
                    Path = e.Path,
                    IsDirectory = Directory.Exists(e.Path),
                    SizeBytes = e.Bytes,
                    SizeMB = Math.Round(e.Bytes / 1024.0 / 1024.0, 1),
                    SizeGB = Math.Round(e.Bytes / 1024.0 / 1024.0 / 1024.0, 2),
                    Percent = totalBytes > 0 ? Math.Round((double)e.Bytes / totalBytes * 100.0, 1) : 0
                })
                .ToList();

            string? parentPath = null;
            if (normalizedTarget != "/")
            {
                parentPath = Path.GetDirectoryName(normalizedTarget);
                if (string.IsNullOrEmpty(parentPath)) parentPath = "/";
            }

            return (true, null, new DiskFoldersSnapshot
            {
                Path = normalizedTarget,
                ParentPath = parentPath,
                TotalBytes = totalBytes,
                TotalGB = Math.Round(totalBytes / 1024.0 / 1024.0 / 1024.0, 2),
                Truncated = timedOut || entries.Count > limit,
                Folders = ordered
            });
        }
        catch (Exception ex)
        {
            return (false, $"Erreur d'analyse : {ex.Message}", null);
        }
    }

    private static string RunArgs(string cmd, string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = cmd,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi);
            if (p == null) return "";
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(3000);
            return output;
        }
        catch
        {
            return "";
        }
    }

    private static string Run(string cmd, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = cmd,
                Arguments = args,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };

            using var p = Process.Start(psi);
            if (p == null) return "";
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(3000);
            return output;
        }
        catch
        {
            return "";
        }
    }
}
