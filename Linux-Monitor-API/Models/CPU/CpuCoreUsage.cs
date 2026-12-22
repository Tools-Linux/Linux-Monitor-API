namespace Linux_Monitor_API.Models.CPU;

public class CpuCoreUsage
{
    public string Core { get; set; } = "";
    public double Usage { get; set; }
    public double? FreqGHz { get; set; }
}

public class CpuSnapshot
{
    public double Usage { get; set; }
    public string Name { get; set; } = "Unknown";
    public string Vendor { get; set; } = "";
    public int Core { get; set; }
    public int PhysicalCores { get; set; }
    public int Sockets { get; set; } = 1;
    public string CacheSize { get; set; } = "";
    public string Virtualization { get; set; } = "";
    public string Governor { get; set; } = "";
    public double? AvgFreqGHz { get; set; }
    public double? MaxFreqGHz { get; set; }
    public double UserPct { get; set; }
    public double SystemPct { get; set; }
    public double IowaitPct { get; set; }
    public double StealPct { get; set; }
    public string Arch { get; set; } = "";
    public int Processes { get; set; }
    public int Threads { get; set; }
    public string Host { get; set; } = "";
    public string Os { get; set; } = "";
    public string Kernel { get; set; } = "";
    public double? TempCpu { get; set; }
    public double? PowerWatts { get; set; }
    public double[] Load { get; set; } = [0, 0, 0];
    public List<CpuCoreUsage> Charge { get; set; } = [];
}
