using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Linux_Monitor_API.Services.Logs;

public class LogsServices
{
    private static readonly string[] FallbackLogFiles =
    [
        "/var/log/syslog",
        "/var/log/messages",
        "/var/log/auth.log",
        "/var/log/dpkg.log",
        "/var/log/alternatives.log"
    ];

    public async Task<object> Get(int count = 100)
    {
        count = Math.Clamp(count, 10, 500);

        var journalLogs = await TryReadJournalctlAsync(count);
        if (journalLogs.Count > 0)
        {
            return new
            {
                count = journalLogs.Count,
                source = "journalctl",
                logs = journalLogs
            };
        }

        var fileLogs = ReadFallbackLogFiles(count);
        return new
        {
            count = fileLogs.Count,
            source = "var-log",
            logs = fileLogs
        };
    }

    private static async Task<List<object>> TryReadJournalctlAsync(int count)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "journalctl",
                Arguments = $"-n {count} --no-pager --output=json",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            });

            if (process == null) return [];

            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();

            if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output))
                return [];

            return output
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(ParseJournalLine)
                .Reverse()
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    private static List<object> ReadFallbackLogFiles(int count)
    {
        var entries = new List<(string Timestamp, string Level, string Service, string Pid, string Message)>();

        // Also include postgres logs if present
        var candidates = new List<string>(FallbackLogFiles);
        try
        {
            if (Directory.Exists("/var/log/postgresql"))
                candidates.AddRange(Directory.EnumerateFiles("/var/log/postgresql", "*.log"));
        }
        catch { }

        foreach (var path in candidates)
        {
            if (!File.Exists(path)) continue;
            try
            {
                var serviceName = Path.GetFileNameWithoutExtension(path);
                var lines = File.ReadLines(path).TakeLast(Math.Max(30, count / 2)).ToList();

                foreach (var raw in lines)
                {
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    entries.Add(ParseTextLogLine(raw, serviceName));
                }
            }
            catch { }
        }

        return entries
            .TakeLast(count)
            .Reverse()
            .Select(e => (object)new
            {
                timestamp = e.Timestamp,
                level = e.Level,
                service = e.Service,
                pid = e.Pid,
                message = e.Message
            })
            .ToList();
    }

    internal static (string Timestamp, string Level, string Service, string Pid, string Message) ParseTextLogLine(
        string line,
        string defaultService)
    {
        string timestamp = DateTimeOffset.UtcNow.ToString("O");
        string message = line.Trim();
        string service = defaultService;
        string pid = "-";

        // Match YYYY-MM-DD HH:MM:SS ...
        var isoMatch = Regex.Match(message, @"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[A-Z]{2,4})?)\s+(.*)$");
        if (isoMatch.Success)
        {
            timestamp = isoMatch.Groups[1].Value.Trim();
            message = isoMatch.Groups[2].Value.Trim();

            var pidMatch = Regex.Match(message, @"^\[(\d+)\]\s*(.*)$");
            if (pidMatch.Success)
            {
                pid = pidMatch.Groups[1].Value;
                message = pidMatch.Groups[2].Value.Trim();
            }
        }

        string level = "INFO";
        var lower = message.ToLowerInvariant();
        if (lower.Contains("error") || lower.Contains("fatal") || lower.Contains("crit") || lower.Contains("failed"))
            level = "ERROR";
        else if (lower.Contains("warn") || lower.Contains("deprecated"))
            level = "WARNING";
        else if (lower.Contains("debug"))
            level = "DEBUG";

        return (timestamp, level, service, pid, message);
    }

    private static object ParseJournalLine(string line)
    {
        try
        {
            using var json = JsonDocument.Parse(line);
            var root = json.RootElement;

            var service = root.TryGetProperty("_SYSTEMD_UNIT", out var unit) && unit.ValueKind == JsonValueKind.String
                ? unit.GetString()
                : root.TryGetProperty("SYSLOG_IDENTIFIER", out var ident) && ident.ValueKind == JsonValueKind.String
                    ? ident.GetString()
                    : "system";

            var pid = root.TryGetProperty("_PID", out var pidProp) && pidProp.ValueKind == JsonValueKind.String
                ? pidProp.GetString()
                : "-";

            var message = "";
            if (root.TryGetProperty("MESSAGE", out var msgProp))
            {
                message = msgProp.ValueKind == JsonValueKind.String
                    ? msgProp.GetString() ?? ""
                    : msgProp.ToString();
            }

            return new
            {
                timestamp = GetTimestamp(root).ToString("O"),
                level = GetLevel(root),
                service = service ?? "system",
                pid = pid ?? "-",
                message
            };
        }
        catch
        {
            return new
            {
                timestamp = DateTimeOffset.UtcNow.ToString("O"),
                level = "INFO",
                service = "system",
                pid = "-",
                message = line
            };
        }
    }

    internal static DateTimeOffset GetTimestamp(JsonElement json)
    {
        if (!json.TryGetProperty("__REALTIME_TIMESTAMP", out var time))
            return DateTimeOffset.UtcNow;

        if (time.ValueKind == JsonValueKind.String && long.TryParse(time.GetString(), out var micro))
            return DateTimeOffset.FromUnixTimeMilliseconds(micro / 1000);

        return DateTimeOffset.UtcNow;
    }

    internal static string GetLevel(JsonElement json)
    {
        if (!json.TryGetProperty("PRIORITY", out var priority) || priority.ValueKind != JsonValueKind.String)
            return "INFO";

        return priority.GetString() switch
        {
            "0" or "1" or "2" or "3" => "ERROR",
            "4" => "WARNING",
            "5" or "6" => "INFO",
            "7" => "DEBUG",
            _ => "INFO"
        };
    }
}
