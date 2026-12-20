using System.Diagnostics;
using System.Globalization;
using Linux_Monitor_API.Models.Processes;

namespace Linux_Monitor_API.Services.Processes;

public class ProcessesServices
{
    public async Task<ProcessesSnapshot> GetAsync(int limit = 50)
    {
        limit = Math.Clamp(limit, 5, 250);
        var list = new List<ProcessItem>();

        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "ps",
                Arguments = "-eo pid=,user:24=,pcpu=,rss=,stat=,start_time=,args= --sort=-pcpu",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });

            if (process != null)
            {
                var output = await process.StandardOutput.ReadToEndAsync();
                await process.WaitForExitAsync();

                foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var line = raw.Trim();
                    if (string.IsNullOrEmpty(line)) continue;

                    var parts = line.Split(' ', 7, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 7) continue;

                    if (!int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var pid))
                        continue;

                    var user = parts[1];
                    double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var cpu);
                    long.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rssKb);
                    var statChar = parts[4].Length > 0 ? parts[4][..1].ToUpperInvariant() : "S";
                    var started = parts[5];
                    var command = parts[6].Trim();

                    // Skip the ps command itself
                    if (command.StartsWith("ps -eo", StringComparison.Ordinal))
                        continue;

                    list.Add(new ProcessItem
                    {
                        Pid = pid,
                        User = user,
                        Cpu = Math.Round(cpu, 1),
                        MemMB = Math.Round(rssKb / 1024.0, 1),
                        State = statChar,
                        Started = started,
                        Command = command
                    });
                }
            }
        }
        catch { }

        return new ProcessesSnapshot
        {
            Total = list.Count,
            Running = list.Count(p => p.State == "R"),
            Processes = list.Take(limit).ToList()
        };
    }
}
