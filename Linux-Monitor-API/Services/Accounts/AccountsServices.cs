using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Services.Logs;

namespace Linux_Monitor_API.Services.Accounts;

public record AccountInfo(string Username, int Uid, string Home, string Shell, bool IsSystem);

public record AccountCommandRecord(DateTimeOffset? Time, string Source, string Command, int Order);

/// <summary>
/// Comptes de la machine et historique des commandes exécutées par chaque compte
/// (historique du shell : bash, zsh, fish ; et commandes lancées via sudo).
/// </summary>
public class AccountsServices
{
    private const string PasswdPath = "/etc/passwd";
    private const long MaxHistoryBytes = 20 * 1024 * 1024;

    private static readonly Regex UsernameRegex = new(@"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?$", RegexOptions.Compiled);

    // zsh EXTENDED_HISTORY : ": 1700000000:0;commande"
    private static readonly Regex ZshExtendedRegex = new(@"^: (?<ts>\d+):\d+;(?<cmd>.*)$", RegexOptions.Compiled);

    private static readonly string[] AuthLogFiles = ["/var/log/auth.log", "/var/log/secure"];

    private static readonly string[] NoLoginShells = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"];

    private record CommandEntry(DateTimeOffset? Time, string Source, string Command, int Order)
    {
        // Date utilisée pour le tri : une commande sans date hérite de la dernière date connue du fichier
        public DateTimeOffset? SortTime { get; init; } = Time;
    }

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

    /// <summary>Retourne les commandes typées (utilisé par le moniteur de commandes sensibles).</summary>
    public async Task<List<AccountCommandRecord>> GetCommandRecordsAsync(AccountInfo account, int count = 100)
    {
        count = Math.Clamp(count, 10, 1000);
        var entries = new List<CommandEntry>();

        var history = ReadShellHistories(account, count);
        if (history.Count > 0) entries.AddRange(history);

        var shellName = string.IsNullOrWhiteSpace(account.Shell) ? "shell" : Path.GetFileName(account.Shell);
        var sudo = await ReadSudoCommandsAsync(account.Username, shellName, count);
        if (sudo.Count > 0) entries.AddRange(sudo);

        return entries
            .OrderByDescending(e => e.SortTime.HasValue)
            .ThenByDescending(e => e.SortTime)
            .ThenByDescending(e => e.Order)
            .Take(count)
            .Select(e => new AccountCommandRecord(e.Time, e.Source, e.Command, e.Order))
            .ToList();
    }

    /// <summary>Commandes exécutées par le compte, de la plus récente à la plus ancienne.</summary>
    public async Task<object> GetCommands(AccountInfo account, int count = 200)
    {
        count = Math.Clamp(count, 10, 1000);

        var entries = new List<CommandEntry>();
        var sources = new List<string>();

        var history = ReadShellHistories(account, count);
        if (history.Count > 0)
        {
            entries.AddRange(history);
            sources.AddRange(history.Select(h => h.Source).Distinct());
        }

        var shellName = string.IsNullOrWhiteSpace(account.Shell) ? "shell" : Path.GetFileName(account.Shell);
        var sudo = await ReadSudoCommandsAsync(account.Username, shellName, count);
        if (sudo.Count > 0)
        {
            entries.AddRange(sudo);
            if (!sources.Contains(shellName)) sources.Add(shellName);
        }

        // Tri par date (la plus récente en premier) puis par ordre dans le fichier ;
        // un historique entièrement sans date (bash sans HISTTIMEFORMAT) passe après.
        var commands = entries
            .OrderByDescending(e => e.SortTime.HasValue)
            .ThenByDescending(e => e.SortTime)
            .ThenByDescending(e => e.Order)
            .Take(count)
            .Select(e => (object)new
            {
                timestamp = e.Time?.ToString("O") ?? "",
                level = "INFO",
                service = e.Source,
                pid = "-",
                message = e.Command
            })
            .ToList();

        return new
        {
            username = account.Username,
            count = commands.Count,
            source = sources.Count > 0 ? string.Join(" + ", sources) : "aucune",
            logs = commands
        };
    }

    // --------------------------------------------------------------------------
    // Historique du shell
    // --------------------------------------------------------------------------
    private static List<CommandEntry> ReadShellHistories(AccountInfo account, int count)
    {
        var result = new List<CommandEntry>();
        if (string.IsNullOrWhiteSpace(account.Home) || !Directory.Exists(account.Home)) return result;

        result.AddRange(ReadBashHistory(account.Home, count));
        result.AddRange(ReadZshHistory(account.Home, count));
        result.AddRange(ReadFishHistory(account.Home, count));
        return result;
    }

    private static List<CommandEntry> ReadBashHistory(string home, int count)
    {
        var lines = ReadSafeLines(home, ".bash_history", count * 2);
        var entries = new List<CommandEntry>();
        DateTimeOffset? pending = null;
        DateTimeOffset? last = null;

        for (var i = 0; i < lines.Count; i++)
        {
            var line = lines[i];
            // Avec HISTTIMEFORMAT, bash écrit "#<epoch>" avant chaque commande
            if (line.Length > 1 && line[0] == '#' && long.TryParse(line.AsSpan(1), out var epoch))
            {
                pending = DateTimeOffset.FromUnixTimeSeconds(epoch);
                last = pending;
                continue;
            }

            if (string.IsNullOrWhiteSpace(line)) continue;
            entries.Add(new CommandEntry(pending, "bash", line.Trim(), i) { SortTime = pending ?? last });
            pending = null;
        }

        return entries;
    }

    private static List<CommandEntry> ReadZshHistory(string home, int count)
    {
        var lines = ReadSafeLines(home, ".zsh_history", count);
        var entries = new List<CommandEntry>();
        DateTimeOffset? last = null;

        for (var i = 0; i < lines.Count; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) continue;

            var m = ZshExtendedRegex.Match(line);
            if (m.Success && long.TryParse(m.Groups["ts"].Value, out var epoch))
            {
                last = DateTimeOffset.FromUnixTimeSeconds(epoch);
                entries.Add(new CommandEntry(last, "zsh", m.Groups["cmd"].Value.Trim(), i));
            }
            else
            {
                entries.Add(new CommandEntry(null, "zsh", line.Trim(), i) { SortTime = last });
            }
        }

        return entries;
    }

    private static List<CommandEntry> ReadFishHistory(string home, int count)
    {
        // Format : "- cmd: commande" puis "  when: <epoch>"
        var lines = ReadSafeLines(home, Path.Combine(".local", "share", "fish", "fish_history"), count * 3);
        var entries = new List<CommandEntry>();
        string? cmd = null;
        var order = 0;

        foreach (var line in lines)
        {
            if (line.StartsWith("- cmd: "))
            {
                if (cmd != null) entries.Add(new CommandEntry(null, "fish", cmd, order++));
                cmd = line[7..].Trim();
            }
            else if (cmd != null && line.TrimStart().StartsWith("when: ") &&
                     long.TryParse(line.TrimStart()[6..].Trim(), out var epoch))
            {
                entries.Add(new CommandEntry(DateTimeOffset.FromUnixTimeSeconds(epoch), "fish", cmd, order++));
                cmd = null;
            }
        }

        if (cmd != null) entries.Add(new CommandEntry(null, "fish", cmd, order));
        return entries;
    }

    /// <summary>
    /// Lit les dernières lignes d'un fichier du dossier personnel, en refusant tout lien
    /// symbolique : l'API tourne en root, un utilisateur ne doit pas pouvoir lui faire lire
    /// un autre fichier (ex : ~/.bash_history -> /etc/shadow).
    /// </summary>
    private static List<string> ReadSafeLines(string home, string relativePath, int maxLines)
    {
        try
        {
            var current = Path.GetFullPath(home);
            foreach (var part in relativePath.Split(Path.DirectorySeparatorChar))
            {
                current = Path.Combine(current, part);
                FileSystemInfo info = File.Exists(current) ? new FileInfo(current) : new DirectoryInfo(current);
                if (!info.Exists || info.LinkTarget != null) return [];
            }

            var file = new FileInfo(current);
            if (file.Length > MaxHistoryBytes) return [];

            return File.ReadLines(current).TakeLast(maxLines).ToList();
        }
        catch
        {
            return [];
        }
    }

    // --------------------------------------------------------------------------
    // Commandes sudo
    // --------------------------------------------------------------------------
    private static async Task<List<CommandEntry>> ReadSudoCommandsAsync(string username, string shellName, int count)
    {
        var fromJournal = await RunJournalctlAsync(["--no-pager", "--output=json", "-n", (count * 5).ToString(), "_COMM=sudo"]);
        var entries = fromJournal
            .Select((e, i) => ToSudoEntry(e.Message, username, shellName, e.Time, i))
            .Where(e => e != null)
            .Select(e => e!)
            .ToList();

        if (entries.Count > 0 || fromJournal.Count > 0) return entries;

        // Repli : fichiers d'authentification
        var order = 0;
        foreach (var path in AuthLogFiles)
        {
            if (!File.Exists(path)) continue;
            try
            {
                foreach (var raw in File.ReadLines(path))
                {
                    var idx = raw.IndexOf("sudo:", StringComparison.Ordinal);
                    if (idx < 0 || !raw.Contains("COMMAND=")) continue;

                    var entry = ToSudoEntry(raw[(idx + 5)..], username, shellName, ParseSyslogTime(raw), order++);
                    if (entry != null) entries.Add(entry);
                }
            }
            catch { }
        }

        return entries;
    }

    // "2026-12-21T10:00:00.000000+00:00 host ..." (rsyslog récent) ou "Dec 21 10:00:00 host ..." (classique)
    private static DateTimeOffset? ParseSyslogTime(string line)
    {
        var first = line.Split(' ', 2)[0];
        if (first.Length >= 19 && DateTimeOffset.TryParse(first, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var iso))
            return iso;

        if (line.Length >= 15 && DateTime.TryParseExact(
                Regex.Replace(line[..15], @"\s+", " "),
                ["MMM d HH:mm:ss", "MMM dd HH:mm:ss"],
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var classic))
        {
            if (classic > DateTime.Now.AddDays(1)) classic = classic.AddYears(-1);
            return new DateTimeOffset(classic);
        }

        return null;
    }

    // Format : "ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/apt update"
    private static CommandEntry? ToSudoEntry(string message, string username, string shellName, DateTimeOffset? time, int order)
    {
        var colon = message.IndexOf(':');
        var cmdIdx = message.IndexOf("COMMAND=", StringComparison.Ordinal);
        if (colon <= 0 || cmdIdx < colon) return null;
        if (message[..colon].Trim() != username) return null;

        var runAs = "root";
        foreach (var field in message[(colon + 1)..cmdIdx].Split(';'))
        {
            var f = field.Trim();
            if (f.StartsWith("USER=")) runAs = f[5..].Trim();
        }

        // Affiché comme tapé dans le shell : "sudo apt update", "sudo -u postgres psql"
        var prefix = runAs == "root" ? "sudo" : $"sudo -u {runAs}";
        return new CommandEntry(time, shellName, $"{prefix} {CleanSudoCommand(message[(cmdIdx + 8)..])}", order);
    }

    private static readonly string[] Shells = ["bash", "sh", "zsh", "dash", "fish"];

    // sudo écrit le chemin complet : "/usr/bin/bash -c apt update" -> "apt update",
    // "/usr/bin/apt update" -> "apt update", "/usr/bin/bash" (sudo -i / sudo -s) -> "bash"
    private static string CleanSudoCommand(string raw)
    {
        var cmd = raw.Trim();
        var space = cmd.IndexOf(' ');
        var exe = space < 0 ? cmd : cmd[..space];
        var args = space < 0 ? "" : cmd[(space + 1)..].TrimStart();

        var name = exe.Contains('/') ? exe[(exe.LastIndexOf('/') + 1)..] : exe;
        if (name.Length == 0) return cmd;

        if (Shells.Contains(name) && args.StartsWith("-c "))
        {
            var inner = args[3..].Trim();
            if (inner.Length > 0) return CleanSudoCommand(inner);
        }

        return args.Length > 0 ? $"{name} {args}" : name;
    }

    private static async Task<List<(DateTimeOffset Time, string Message)>> RunJournalctlAsync(IEnumerable<string> args)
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

            var result = new List<(DateTimeOffset, string)>();
            foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    using var json = JsonDocument.Parse(line);
                    var root = json.RootElement;
                    if (!root.TryGetProperty("MESSAGE", out var msg) || msg.ValueKind != JsonValueKind.String) continue;
                    result.Add((LogsServices.GetTimestamp(root), msg.GetString() ?? ""));
                }
                catch { }
            }
            return result;
        }
        catch
        {
            return [];
        }
    }
}
