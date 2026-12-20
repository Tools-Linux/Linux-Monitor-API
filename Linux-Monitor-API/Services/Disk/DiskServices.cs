using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Linux_Monitor_API.Models.Disk;

namespace Linux_Monitor_API.Services.Disk;

public class DiskServices
{
    private static readonly HashSet<string> IgnoredFsTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "tmpfs", "devtmpfs", "squashfs", "proc", "sysfs", "cgroup", "cgroup2",
        "devpts", "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs",
        "pstore", "bpf", "autofs", "ramfs", "nsfs", "fusectl", "configfs"
    };

    private readonly object _ioLock = new();
    private Dictionary<string, (ulong ReadSectors, ulong WriteSectors)> _prevDiskStats = new();
    private DateTimeOffset _prevDiskStatsTime = DateTimeOffset.MinValue;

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

        // Prefer real block devices over overlay when both reference the same underlying filesystem,
        // except keep "/" first so root mount is always represented cleanly.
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

            // Skip virtual/bind mounts pointing to single files (e.g. /etc/resolv.conf, /etc/hosts)
            if (m.Mount.StartsWith("/etc/", StringComparison.Ordinal) ||
                m.Mount.StartsWith("/proc", StringComparison.Ordinal) ||
                m.Mount.StartsWith("/sys", StringComparison.Ordinal) ||
                m.Mount.StartsWith("/dev", StringComparison.Ordinal))
                continue;

            var dedupeKey = m.Source == "overlay" ? $"overlay:{m.Mount}" : m.Source;
            if (!seenSources.Add(dedupeKey))
                continue;

            // Avoid double-counting container bind mounts backed by the exact same host volume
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
                // Sum primary block device I/O for container root overlay
                var primary = ioRates.FirstOrDefault(kv => !kv.Key.StartsWith("loop", StringComparison.Ordinal) && !kv.Key.StartsWith("sr", StringComparison.Ordinal));
                if (!string.IsNullOrEmpty(primary.Key))
                {
                    readMBps = primary.Value.ReadMBps;
                    writeMBps = primary.Value.WriteMBps;
                }
            }

            var health = usagePct >= 90 ? "critical" : usagePct >= 80 ? "warn" : "ok";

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
                TempC = null,
                ReadMBps = Math.Round(readMBps, 2),
                WriteMBps = Math.Round(writeMBps, 2),
                Health = health
            });
        }

        // Fallback to root "/" if filter removed everything
        if (snapshot.Disks.Count == 0 && mounts.Count > 0)
        {
            var root = mounts.Any(m => m.Mount == "/")
                ? mounts.First(m => m.Mount == "/")
                : mounts[0];
            var sizeGb = Math.Round(root.SizeBytes / 1024d / 1024d / 1024d, 2);
            var usedGb = Math.Round(root.UsedBytes / 1024d / 1024d / 1024d, 2);
            var freeGb = Math.Round(root.AvailBytes / 1024d / 1024d / 1024d, 2);
            var usagePct = sizeGb > 0 ? Math.Round((usedGb / sizeGb) * 100.0, 1) : 0;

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
                Health = usagePct >= 90 ? "critical" : usagePct >= 80 ? "warn" : "ok"
            });
        }

        snapshot.TotalGb = Math.Round(snapshot.Disks.Sum(x => x.SizeGB), 2);
        snapshot.UsedGb = Math.Round(snapshot.Disks.Sum(x => x.UsedGB), 2);
        snapshot.FreeGb = Math.Round(snapshot.Disks.Sum(x => x.FreeGB), 2);
        snapshot.Usage = snapshot.TotalGb == 0
            ? 0
            : Math.Round((snapshot.UsedGb / snapshot.TotalGb) * 100.0, 1);

        return snapshot;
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

                                // 1 sector = 512 bytes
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
            var json = Run("lsblk", "-J -b -o NAME,MODEL,TYPE");
            if (string.IsNullOrWhiteSpace(json)) return models;

            var root = JsonSerializer.Deserialize<LsblkRoot>(json);
            foreach (var dev in root?.Blockdevices ?? [])
            {
                if (dev.Type == "disk" && !string.IsNullOrWhiteSpace(dev.Model))
                {
                    models[dev.Name] = dev.Model.Trim();
                }
            }
        }
        catch { }

        return models;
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
        // nvme0n1p1 -> nvme0n1
        var pIdx = name.LastIndexOf('p');
        if (name.StartsWith("nvme", StringComparison.Ordinal) && pIdx > 0 && name[(pIdx + 1)..].All(char.IsDigit))
            return name[..pIdx];
        // sda1 -> sda
        return name.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9');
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
