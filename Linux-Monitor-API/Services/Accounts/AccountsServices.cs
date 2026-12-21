using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Services.Logs;

namespace Linux_Monitor_API.Services.Accounts;

public record AccountInfo(string Username, int Uid, string Home, string Shell, bool IsSystem);

public class AccountsServices
{
    private const string PasswdPath = "/etc/passwd";

    private static readonly Regex UsernameRegex = new(@"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?$", RegexOptions.Compiled);

    private static readonly string[] AuthLogFiles = ["/var/log/auth.log", "/var/log/secure"];

    private static readonly string[] NoLoginShells = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"];

    private record LogEntry(DateTimeOffset Time, string Level, string Service, string Pid, string Message, string Key);

    public List<AccountInfo> GetAccounts()
    {
        var accounts = new List<AccountInfo>();
        if (!File.Exists(PasswdPath)) return accounts;

        foreach (var line in File.ReadLines(PasswdPath))
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;

            var parts = line.Split(':');
            if (parts.Length < 7 || !int.TryParse(parts[2], out var uid)) continue;

            var shell = parts[6].Trim();
            var isSystem = uid != 0 && (uid < 1000 || uid == 65534 || NoLoginShells.Contains(shell));

            accounts.Add(new AccountInfo(parts[0], uid, parts[5], shell, isSystem));
        }

        return accounts
            .OrderBy(a => a.IsSystem)
            .ThenBy(a => a.Uid)
            .ToList();
    }

    public AccountInfo? FindAccount(string username)
    {
        if (string.IsNullOrWhiteSpace(username) || !UsernameRegex.IsMatch(username)) return null;
        return GetAccounts().FirstOrDefault(a => a.Username == username);
    }

    public async Task<object> GetLogs(AccountInfo account, int count = 200)
    {
        count = Math.Clamp(count, 10, 500);

        // 1. Journaux émis par les processus du compte (UID)
        var byUid = await RunJournalctlAsync(["--no-pager", "--output=json", "-n", count.ToString(), $"_UID={account.Uid}"]);

        // 2. Événements d'authentification qui mentionnent le compte (ssh, sudo, su, login…)
        var auth = (await RunJournalctlAsync(
                ["--no-pager", "--output=json", "-n", (count * 10).ToString(), "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]))
            .Where(e => MentionsUser(e.Message, account.Username))
            .ToList();

        var journal = byUid.Concat(auth).ToList();
        if (journal.Count > 0)
        {
            var logs = journal
                .GroupBy(e => e.Key)
                .Select(g => g.First())
                .OrderByDescending(e => e.Time)
                .Take(count)
                .Select(ToDto)
                .ToList();

            return new { username = account.Username, count = logs.Count, source = "journalctl", logs };
        }

        // 3. Repli sur les fichiers d'authentification
        var fileLogs = ReadAuthFiles(account.Username, count);
        return new { username = account.Username, count = fileLogs.Count, source = "var-log", logs = fileLogs };
    }

    private static bool MentionsUser(string message, string username) =>
        Regex.IsMatch(message, $@"(^|[^A-Za-z0-9_.-]){Regex.Escape(username)}($|[^A-Za-z0-9_.-])");

    private static object ToDto(LogEntry e) => new
    {
        timestamp = e.Time.ToString("O"),
        level = e.Level,
        service = e.Service,
        pid = e.Pid,
        message = e.Message
    };

    private static async Task<List<LogEntry>> RunJournalctlAsync(IEnumerable<string> args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "journalctl",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var process = Process.Start(psi);
            if (process == null) return [];

            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();

            if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output)) return [];

            return output
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(ParseJournalLine)
                .Where(e => e != null)
                .Select(e => e!)
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    private static LogEntry? ParseJournalLine(string line)
    {
        try
        {
            using var json = JsonDocument.Parse(line);
            var root = json.RootElement;

            string? Str(string name) =>
                root.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

            var service = Str("_SYSTEMD_UNIT") ?? Str("SYSLOG_IDENTIFIER") ?? "system";
            var message = root.TryGetProperty("MESSAGE", out var msg)
                ? (msg.ValueKind == JsonValueKind.String ? msg.GetString() ?? "" : msg.ToString())
                : "";
            var key = Str("__CURSOR") ?? $"{Str("__REALTIME_TIMESTAMP")}-{message}";

            return new LogEntry(
                LogsServices.GetTimestamp(root),
                LogsServices.GetLevel(root),
                service,
                Str("_PID") ?? "-",
                message,
                key);
        }
        catch
        {
            return null;
        }
    }

    private static List<object> ReadAuthFiles(string username, int count)
    {
        var entries = new List<object>();

        foreach (var path in AuthLogFiles)
        {
            if (!File.Exists(path)) continue;
            try
            {
                var service = Path.GetFileNameWithoutExtension(path);
                foreach (var raw in File.ReadLines(path))
                {
                    if (string.IsNullOrWhiteSpace(raw) || !MentionsUser(raw, username)) continue;

                    var e = LogsServices.ParseTextLogLine(raw, service);
                    entries.Add(new { timestamp = e.Timestamp, level = e.Level, service = e.Service, pid = e.Pid, message = e.Message });
                }
            }
            catch { }
        }

        return entries.TakeLast(count).Reverse().ToList();
    }
}
