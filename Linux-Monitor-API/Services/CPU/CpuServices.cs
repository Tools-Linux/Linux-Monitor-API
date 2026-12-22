using System.Globalization;
using System.Runtime.InteropServices;
using Linux_Monitor_API.Models.CPU;

namespace Linux_Monitor_API.Services.CPU;

public class CpuServices
{
    private record CpuTimeSample(ulong User, ulong System, ulong Idle, ulong Iowait, ulong Steal, ulong Total);

    private readonly object _lock = new();
    private CpuTimeSample? _prevTotal;
    private Dictionary<string, (ulong Idle, ulong Total)>? _prevCores;
    private (double EnergyUj, DateTimeOffset Time)? _prevEnergy;

    private readonly string _cpuName;
    private readonly string _vendor;
    private readonly int _coreCount;
    private readonly int _physicalCores;
    private readonly int _sockets;
    private readonly string _cacheSize;
    private readonly string _virtualization;
    private readonly double? _maxFreqGhz;
    private readonly string _arch;
    private readonly string _hostname;
    private readonly string _osName;
    private readonly string _kernel;

    public CpuServices()
    {
        var meta = ReadCpuStaticMetadata();
        _cpuName = meta.ModelName;
        _vendor = meta.Vendor;
        _coreCount = Environment.ProcessorCount;
        _physicalCores = meta.PhysicalCores;
        _sockets = meta.Sockets;
        _cacheSize = meta.CacheSize;
        _virtualization = meta.Virtualization;
        _maxFreqGhz = ReadMaxFreqGHz();
        _arch = RuntimeInformation.OSArchitecture.ToString();
        _hostname = Environment.MachineName;
        _osName = ReadOsName();
        _kernel = ReadKernelVersion();
    }

    public async Task<CpuSnapshot> Get()
    {
        bool needsPrime;
        lock (_lock)
        {
            needsPrime = _prevTotal == null || _prevCores == null;
        }

        if (needsPrime)
        {
            var first = ReadAllCpuStats();
            lock (_lock)
            {
                _prevTotal = first.Total;
                _prevCores = first.Cores;
            }
            await Task.Delay(150);
        }

        var current = ReadAllCpuStats();

        double totalUsage = 0;
        double userPct = 0;
        double systemPct = 0;
        double iowaitPct = 0;
        double stealPct = 0;
        var cores = new List<CpuCoreUsage>();
        var freqs = ReadCoreFrequencies();

        lock (_lock)
        {
            if (_prevTotal != null)
            {
                var totalDelta = current.Total.Total >= _prevTotal.Total
                    ? current.Total.Total - _prevTotal.Total
                    : 0;
                var idleDelta = current.Total.Idle >= _prevTotal.Idle
                    ? current.Total.Idle - _prevTotal.Idle
                    : 0;
                var userDelta = current.Total.User >= _prevTotal.User
                    ? current.Total.User - _prevTotal.User
                    : 0;
                var sysDelta = current.Total.System >= _prevTotal.System
                    ? current.Total.System - _prevTotal.System
                    : 0;
                var iowaitDelta = current.Total.Iowait >= _prevTotal.Iowait
                    ? current.Total.Iowait - _prevTotal.Iowait
                    : 0;
                var stealDelta = current.Total.Steal >= _prevTotal.Steal
                    ? current.Total.Steal - _prevTotal.Steal
                    : 0;

                if (totalDelta > 0)
                {
                    totalUsage = Math.Clamp((1.0 - (double)idleDelta / totalDelta) * 100.0, 0, 100);
                    userPct = Math.Clamp((double)userDelta / totalDelta * 100.0, 0, 100);
                    systemPct = Math.Clamp((double)sysDelta / totalDelta * 100.0, 0, 100);
                    iowaitPct = Math.Clamp((double)iowaitDelta / totalDelta * 100.0, 0, 100);
                    stealPct = Math.Clamp((double)stealDelta / totalDelta * 100.0, 0, 100);
                }
            }

            foreach (var (coreName, stat) in current.Cores)
            {
                double coreUsage = 0;
                if (_prevCores != null && _prevCores.TryGetValue(coreName, out var prevStat))
                {
                    var totalDelta = stat.Total >= prevStat.Total ? stat.Total - prevStat.Total : 0;
                    var idleDelta = stat.Idle >= prevStat.Idle ? stat.Idle - prevStat.Idle : 0;

                    coreUsage = totalDelta == 0
                        ? 0
                        : Math.Clamp(100.0 * (totalDelta - idleDelta) / totalDelta, 0, 100);
                }

                freqs.TryGetValue(coreName, out var freqGhz);

                cores.Add(new CpuCoreUsage
                {
                    Core = coreName,
                    Usage = Math.Round(coreUsage, 1),
                    FreqGHz = freqGhz > 0 ? Math.Round(freqGhz, 2) : null
                });
            }

            _prevTotal = current.Total;
            _prevCores = current.Cores;
        }

        var (processCount, threadCount) = CountProcessesAndThreads();
        var load = ReadLoadAverage();
        var tempCpu = GetCpuTemperature();
        var powerWatts = GetPowerWatts();
        var validFreqs = cores.Where(c => c.FreqGHz.HasValue).Select(c => c.FreqGHz!.Value).ToList();
        double? avgFreq = validFreqs.Count > 0 ? Math.Round(validFreqs.Average(), 2) : null;
        var logicalCount = cores.Count > 0 ? cores.Count : _coreCount;

        return new CpuSnapshot
        {
            Usage = Math.Round(totalUsage, 2),
            Name = _cpuName,
            Vendor = _vendor,
            Core = logicalCount,
            PhysicalCores = _physicalCores > 0 ? _physicalCores : logicalCount,
            Sockets = _sockets > 0 ? _sockets : 1,
            CacheSize = _cacheSize,
            Virtualization = _virtualization,
            Governor = ReadGovernor(),
            AvgFreqGHz = avgFreq,
            MaxFreqGHz = _maxFreqGhz,
            UserPct = Math.Round(userPct, 1),
            SystemPct = Math.Round(systemPct, 1),
            IowaitPct = Math.Round(iowaitPct, 1),
            StealPct = Math.Round(stealPct, 1),
            Arch = _arch,
            Processes = processCount,
            Threads = threadCount,
            Host = _hostname,
            Os = _osName,
            Kernel = _kernel,
            TempCpu = tempCpu,
            PowerWatts = powerWatts,
            Load = load,
            Charge = cores
        };
    }

    private static (
        string ModelName,
        string Vendor,
        int PhysicalCores,
        int Sockets,
        string CacheSize,
        string Virtualization) ReadCpuStaticMetadata()
    {
        string modelName = "Unknown CPU";
        string vendor = "";
        int coresPerSocket = 0;
        var sockets = new HashSet<string>(StringComparer.Ordinal);
        string cacheSize = "";
        string virt = "";

        try
        {
            if (!File.Exists("/proc/cpuinfo"))
                return (modelName, vendor, 0, 1, cacheSize, virt);

            var lines = File.ReadLines("/proc/cpuinfo").ToList();

            var modelLine = lines
                .FirstOrDefault(l => l.StartsWith("model name", StringComparison.OrdinalIgnoreCase))
                ?.Split(':', 2);
            if (modelLine is { Length: 2 } && !string.IsNullOrWhiteSpace(modelLine[1]))
            {
                modelName = modelLine[1].Trim();
            }
            else
            {
                var fallback = lines
                    .FirstOrDefault(l =>
                        l.StartsWith("Hardware", StringComparison.OrdinalIgnoreCase) ||
                        l.StartsWith("Model\t", StringComparison.Ordinal) ||
                        l.StartsWith("Model ", StringComparison.Ordinal))
                    ?.Split(':', 2);
                if (fallback is { Length: 2 } && !string.IsNullOrWhiteSpace(fallback[1]))
                    modelName = fallback[1].Trim();
            }

            foreach (var line in lines)
            {
                var parts = line.Split(':', 2);
                if (parts.Length != 2) continue;
                var key = parts[0].Trim();
                var val = parts[1].Trim();

                if (string.IsNullOrEmpty(vendor) && key.Equals("vendor_id", StringComparison.OrdinalIgnoreCase))
                    vendor = val;
                else if (string.IsNullOrEmpty(cacheSize) && key.Equals("cache size", StringComparison.OrdinalIgnoreCase))
                    cacheSize = val;
                else if (coresPerSocket == 0 && key.Equals("cpu cores", StringComparison.OrdinalIgnoreCase) && int.TryParse(val, out var c))
                    coresPerSocket = c;
                else if (key.Equals("physical id", StringComparison.OrdinalIgnoreCase))
                    sockets.Add(val);
                else if (string.IsNullOrEmpty(virt) && key.Equals("flags", StringComparison.OrdinalIgnoreCase))
                {
                    var flags = val.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    var hasVmx = flags.Contains("vmx");
                    var hasSvm = flags.Contains("svm");
                    var hasHyp = flags.Contains("hypervisor");

                    if (hasVmx && hasHyp) virt = "Intel VT-x (VM imbriquée)";
                    else if (hasSvm && hasHyp) virt = "AMD-V (VM imbriquée)";
                    else if (hasVmx) virt = "Intel VT-x";
                    else if (hasSvm) virt = "AMD-V";
                    else if (hasHyp) virt = "Invité virtualisé (Hyperviseur)";
                    else virt = "Non exposée";
                }
            }
        }
        catch { }

        var socketCount = Math.Max(1, sockets.Count);
        var physicalCores = coresPerSocket > 0 ? coresPerSocket * socketCount : 0;
        return (modelName, vendor, physicalCores, socketCount, cacheSize, virt);
    }

    private static string ReadGovernor()
    {
        try
        {
            const string path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor";
            if (File.Exists(path))
                return File.ReadAllText(path).Trim();
        }
        catch { }
        return "";
    }

    private static double? ReadMaxFreqGHz()
    {
        try
        {
            const string path = "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq";
            if (File.Exists(path) && double.TryParse(File.ReadAllText(path).Trim(), CultureInfo.InvariantCulture, out var khz) && khz > 0)
                return Math.Round(khz / 1_000_000.0, 2);
        }
        catch { }
        return null;
    }

    private static string ReadOsName()
    {
        try
        {
            if (File.Exists("/etc/os-release"))
            {
                var line = File.ReadLines("/etc/os-release")
                    .FirstOrDefault(x => x.StartsWith("PRETTY_NAME=", StringComparison.Ordinal));
                if (line != null)
                    return line.Split('=', 2)[1].Trim().Trim('"');
            }
        }
        catch { }

        return RuntimeInformation.OSDescription;
    }

    private static string ReadKernelVersion()
    {
        try
        {
            if (File.Exists("/proc/sys/kernel/osrelease"))
                return File.ReadAllText("/proc/sys/kernel/osrelease").Trim();
        }
        catch { }

        return Environment.OSVersion.VersionString;
    }

    private static double[] ReadLoadAverage()
    {
        try
        {
            if (File.Exists("/proc/loadavg"))
            {
                var parts = File.ReadAllText("/proc/loadavg")
                    .Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 3)
                {
                    return
                    [
                        Math.Round(double.Parse(parts[0], CultureInfo.InvariantCulture), 2),
                        Math.Round(double.Parse(parts[1], CultureInfo.InvariantCulture), 2),
                        Math.Round(double.Parse(parts[2], CultureInfo.InvariantCulture), 2)
                    ];
                }
            }
        }
        catch { }

        return [0, 0, 0];
    }

    private static (int Processes, int Threads) CountProcessesAndThreads()
    {
        int processes = 0;
        int threads = 0;

        try
        {
            foreach (var proc in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(proc), out _))
                    continue;

                processes++;
                try
                {
                    var taskDir = Path.Combine(proc, "task");
                    if (Directory.Exists(taskDir))
                        threads += Directory.EnumerateDirectories(taskDir).Count();
                    else
                        threads++;
                }
                catch
                {
                    threads++;
                }
            }
        }
        catch { }

        return (processes, threads);
    }

    private static Dictionary<string, double> ReadCoreFrequencies()
    {
        var freqs = new Dictionary<string, double>();
        try
        {
            if (!File.Exists("/proc/cpuinfo")) return freqs;
            int currentProcessor = -1;
            foreach (var line in File.ReadLines("/proc/cpuinfo"))
            {
                if (line.StartsWith("processor", StringComparison.OrdinalIgnoreCase))
                {
                    var parts = line.Split(':', 2);
                    if (parts.Length == 2 && int.TryParse(parts[1].Trim(), out var id))
                        currentProcessor = id;
                }
                else if (currentProcessor >= 0 && line.StartsWith("cpu MHz", StringComparison.OrdinalIgnoreCase))
                {
                    var parts = line.Split(':', 2);
                    if (parts.Length == 2 &&
                        double.TryParse(parts[1].Trim(), CultureInfo.InvariantCulture, out var mhz))
                    {
                        freqs[$"cpu{currentProcessor}"] = mhz / 1000.0;
                    }
                }
            }
        }
        catch { }

        return freqs;
    }

    private static double? GetCpuTemperature()
    {
        try
        {
            if (Directory.Exists("/sys/class/thermal"))
            {
                foreach (var zone in Directory.EnumerateDirectories("/sys/class/thermal", "thermal_zone*"))
                {
                    var tempFile = Path.Combine(zone, "temp");
                    if (!File.Exists(tempFile)) continue;
                    var raw = File.ReadAllText(tempFile).Trim();
                    if (double.TryParse(raw, CultureInfo.InvariantCulture, out var val) && val > 0)
                    {
                        var tempC = val > 1000 ? val / 1000.0 : val;
                        if (tempC is > 0 and < 150)
                            return Math.Round(tempC, 1);
                    }
                }
            }

            if (Directory.Exists("/sys/class/hwmon"))
            {
                foreach (var hwmon in Directory.EnumerateDirectories("/sys/class/hwmon", "hwmon*"))
                {
                    foreach (var tempFile in Directory.EnumerateFiles(hwmon, "temp*_input"))
                    {
                        var raw = File.ReadAllText(tempFile).Trim();
                        if (double.TryParse(raw, CultureInfo.InvariantCulture, out var val) && val > 0)
                        {
                            var tempC = val > 1000 ? val / 1000.0 : val;
                            if (tempC is > 0 and < 150)
                                return Math.Round(tempC, 1);
                        }
                    }
                }
            }
        }
        catch { }

        return null;
    }

    private double? GetPowerWatts()
    {
        const string raplPath = "/sys/class/powercap/intel-rapl:0/energy_uj";
        try
        {
            if (!File.Exists(raplPath)) return null;
            var raw = File.ReadAllText(raplPath).Trim();
            if (!double.TryParse(raw, CultureInfo.InvariantCulture, out var energyUj)) return null;

            var now = DateTimeOffset.UtcNow;
            lock (_lock)
            {
                if (_prevEnergy.HasValue)
                {
                    var dt = (now - _prevEnergy.Value.Time).TotalSeconds;
                    var dEnergy = energyUj - _prevEnergy.Value.EnergyUj;
                    _prevEnergy = (energyUj, now);

                    if (dt > 0.1 && dEnergy >= 0)
                        return Math.Round((dEnergy / 1_000_000.0) / dt, 1);
                }
                else
                {
                    _prevEnergy = (energyUj, now);
                }
            }
        }
        catch { }

        return null;
    }

    private static (CpuTimeSample Total, Dictionary<string, (ulong Idle, ulong Total)> Cores) ReadAllCpuStats()
    {
        CpuTimeSample totalStat = new(0, 0, 0, 0, 0, 0);
        var coreStats = new Dictionary<string, (ulong Idle, ulong Total)>();

        foreach (var line in File.ReadLines("/proc/stat"))
        {
            if (!line.StartsWith("cpu", StringComparison.Ordinal))
                break;

            var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 5) continue;

            ulong user = ParseUlong(p, 1);
            ulong nice = ParseUlong(p, 2);
            ulong system = ParseUlong(p, 3);
            ulong idle = ParseUlong(p, 4);
            ulong iowait = ParseUlong(p, 5);
            ulong irq = ParseUlong(p, 6);
            ulong softirq = ParseUlong(p, 7);
            ulong steal = ParseUlong(p, 8);

            ulong idleAll = idle + iowait;
            ulong totalAll = user + nice + system + idle + iowait + irq + softirq + steal;

            if (p[0] == "cpu")
                totalStat = new CpuTimeSample(user + nice, system + irq + softirq, idleAll, iowait, steal, totalAll);
            else
                coreStats[p[0]] = (idleAll, totalAll);
        }

        return (totalStat, coreStats);
    }

    private static ulong ParseUlong(string[] parts, int idx) =>
        idx < parts.Length && ulong.TryParse(parts[idx], CultureInfo.InvariantCulture, out var v) ? v : 0;
}
