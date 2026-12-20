using Linux_Monitor_API.Models.Memory;

namespace Linux_Monitor_API.Services.Memory;

public class MemoryServices
{
    public Task<MemoryInfo> GetAsync()
    {
        var lines = File.ReadAllLines("/proc/meminfo");

        long totalKb = 0;
        long freeKb = 0;
        long availableKb = 0;
        long buffersKb = 0;
        long cachedKb = 0;
        long swapTotalKb = 0;
        long swapFreeKb = 0;

        foreach (var line in lines)
        {
            if (line.StartsWith("MemTotal:")) totalKb = ParseKb(line);
            else if (line.StartsWith("MemFree:")) freeKb = ParseKb(line);
            else if (line.StartsWith("MemAvailable:")) availableKb = ParseKb(line);
            else if (line.StartsWith("Buffers:")) buffersKb = ParseKb(line);
            else if (line.StartsWith("Cached:")) cachedKb = ParseKb(line);
            else if (line.StartsWith("SwapTotal:")) swapTotalKb = ParseKb(line);
            else if (line.StartsWith("SwapFree:")) swapFreeKb = ParseKb(line);
        }

        if (availableKb == 0)
            availableKb = freeKb + buffersKb + cachedKb;

        var usedKb = Math.Max(0, totalKb - availableKb);
        var swapUsedKb = Math.Max(0, swapTotalKb - swapFreeKb);

        var usagePercent = totalKb == 0
            ? 0
            : Math.Round((double)usedKb / totalKb * 100.0, 2);

        var swapUsage = swapTotalKb == 0
            ? 0
            : Math.Round((double)swapUsedKb / swapTotalKb * 100.0, 2);

        const double kbPerMb = 1024.0;
        const double kbPerGb = 1024.0 * 1024.0;

        return Task.FromResult(new MemoryInfo
        {
            Total = totalKb,
            Used = usedKb,
            Available = availableKb,
            Usage = usagePercent,

            TotalMb = Math.Round(totalKb / kbPerMb, 1),
            UsedMb = Math.Round(usedKb / kbPerMb, 1),
            AvailableMb = Math.Round(availableKb / kbPerMb, 1),
            FreeMb = Math.Round(availableKb / kbPerMb, 1),
            UsagePercent = usagePercent,

            TotalGb = Math.Round(totalKb / kbPerGb, 2),
            UsedGb = Math.Round(usedKb / kbPerGb, 2),
            FreeGb = Math.Round(availableKb / kbPerGb, 2),
            CachedGb = Math.Round((cachedKb + buffersKb) / kbPerGb, 2),

            SwapTotalGb = Math.Round(swapTotalKb / kbPerGb, 2),
            SwapUsedGb = Math.Round(swapUsedKb / kbPerGb, 2),
            SwapUsage = swapUsage
        });
    }

    private static long ParseKb(string line)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
            return 0;

        return long.TryParse(parts[1], out var val) ? val : 0;
    }
}
