namespace Linux_Monitor_API.Models.Memory;

public class MemoryInfo
{
    public long Total { get; set; }
    public long Used { get; set; }
    public long Available { get; set; }
    public double Usage { get; set; }

    public double TotalMb { get; set; }
    public double UsedMb { get; set; }
    public double AvailableMb { get; set; }
    public double FreeMb { get; set; }
    public double UsagePercent { get; set; }

    public double TotalGb { get; set; }
    public double UsedGb { get; set; }
    public double FreeGb { get; set; }
    public double CachedGb { get; set; }

    public double BuffersGb { get; set; }
    public double PageCacheGb { get; set; }
    public double SlabGb { get; set; }
    public double ShmemGb { get; set; }
    public double DirtyGb { get; set; }
    public double ActiveGb { get; set; }
    public double InactiveGb { get; set; }
    public double MemFreeRawGb { get; set; }

    public double SwapTotalGb { get; set; }
    public double SwapUsedGb { get; set; }
    public double SwapFreeGb { get; set; }
    public double SwapUsage { get; set; }
    public int? Swappiness { get; set; }
    public long HugePagesTotal { get; set; }
    public long HugePagesFree { get; set; }
}
