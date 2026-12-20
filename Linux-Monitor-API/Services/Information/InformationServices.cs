using System.Globalization;
using System.Runtime.InteropServices;

namespace Linux_Monitor_API.Services.Information;

public class InformationServices
{
    public async Task<object> Get()
    {
        double uptimeSeconds = 0;
        try
        {
            var content = await File.ReadAllTextAsync("/proc/uptime");
            uptimeSeconds = double.Parse(
                content.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0],
                CultureInfo.InvariantCulture);
        }
        catch { }

        var uptime = TimeSpan.FromSeconds(uptimeSeconds);
        var formattedUptime = uptime.Days > 0
            ? $"{uptime.Days}j {uptime.Hours:00}h {uptime.Minutes:00}m {uptime.Seconds:00}s"
            : $"{uptime.Hours:00}h {uptime.Minutes:00}m {uptime.Seconds:00}s";

        string osName = RuntimeInformation.OSDescription;
        try
        {
            if (File.Exists("/etc/os-release"))
            {
                var line = File.ReadLines("/etc/os-release")
                    .FirstOrDefault(x => x.StartsWith("PRETTY_NAME=", StringComparison.Ordinal));
                if (line != null)
                    osName = line.Split('=', 2)[1].Trim().Trim('"');
            }
        }
        catch { }

        string kernel = "";
        try
        {
            if (File.Exists("/proc/sys/kernel/osrelease"))
                kernel = File.ReadAllText("/proc/sys/kernel/osrelease").Trim();
        }
        catch { }

        return new
        {
            time = formattedUptime,
            uptimeSeconds = Math.Round(uptimeSeconds, 0),
            hostname = Environment.MachineName,
            os = osName,
            kernel,
            arch = RuntimeInformation.OSArchitecture.ToString(),
            serverTime = DateTimeOffset.UtcNow.ToString("O")
        };
    }
}
