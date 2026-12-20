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
    public int Core { get; set; }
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
