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

    public double SwapTotalGb { get; set; }
    public double SwapUsedGb { get; set; }
    public double SwapUsage { get; set; }
}
