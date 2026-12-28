using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Linux_Monitor_API.Models.Firewall;
using Linux_Monitor_API.Services.Network;

namespace Linux_Monitor_API.Services.Firewall;

public class FirewallException(string message) : Exception(message);

public class FirewallService(NetworkServices network)
{
    private const string UserRulesPath = "/etc/ufw/user.rules";
    private const string User6RulesPath = "/etc/ufw/user6.rules";
    private const string DefaultsPath = "/etc/default/ufw";
    private const string SshConfigPath = "/etc/ssh/sshd_config";
    private const string RuleGone = "Cette règle n'existe plus : la liste a changé entre-temps.";

    private static readonly string[] BinaryDirectories =
        ["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"];

    private readonly SemaphoreSlim _lock = new(1, 1);
    private string? _version;

    // Un profil d'application peut tenir sur plusieurs lignes, qui ne comptent que pour une règle
    private record Entry(List<UfwRule> Lines)
    {
        public UfwRule First => Lines[0];
    }

    private record Rule(string Id, Entry? V4, Entry? V6)
    {
        public Entry Main => V4 ?? V6!;
        public Entry? In(bool v6) => v6 ? V6 : V4;
    }

    public async Task<FirewallSnapshot> GetSnapshotAsync(FirewallClient client)
    {
        if (FindBinary("ufw") is not { } ufw)
            return new FirewallSnapshot { Installed = false, OtherFirewall = await FindOtherFirewallAsync() };

        await _lock.WaitAsync();
        try
        {
            var state = await ReadStateAsync(ufw);
            _version ??= (await RunAsync(ufw, ["version"])).Output.Split('\n')[0].Replace("ufw", "").Trim();
            return new FirewallSnapshot
            {
                Installed = true,
                Active = state.Active,
                Version = _version == "" ? null : _version,
                Ipv6 = state.Ipv6,
                DefaultIncoming = state.DefaultIncoming,
                DefaultOutgoing = ReadPolicy("DEFAULT_OUTPUT_POLICY", "allow"),
                SshPorts = await FindSshPortsAsync(),
                PanelPort = client.PanelPort,
                ClientIp = client.Ip,
                Rules = Group(state).Select(Describe).ToList()
            };
        }
        finally
        {
            _lock.Release();
        }
    }

    public Task<FirewallResult> AddRuleAsync(FirewallRuleRequest request, FirewallClient client) =>
        ChangeAsync(async (ufw, state) =>
        {
            var (rules, error) = UfwInput.Read(request, state.Ipv6);
            return error != null
                ? new FirewallResult(400, error)
                : await SaveRulesAsync(ufw, state, rules, null, request, client);
        });

    public Task<FirewallResult> UpdateRuleAsync(string id, FirewallRuleRequest request, FirewallClient client) =>
        ChangeAsync(async (ufw, state) =>
        {
            var old = Group(state).Find(r => r.Id == id);
            if (old == null) return new FirewallResult(409, RuleGone);
            var line = old.Main.First;
            if (line.Route || line.Direction != "in" || line.App != "" || line.Condition() != null ||
                line.Protocol is not ("any" or "tcp" or "udp"))
                return new FirewallResult(400, "Cette règle est trop particulière pour être modifiée ici.");

            var (rules, error) = UfwInput.Read(request, state.Ipv6);
            if (error != null) return new FirewallResult(400, error);
            return await SaveRulesAsync(
                ufw, state, rules.Select(r => r with { Log = line.Log }).ToList(), old, request, client);
        });

    public Task<FirewallResult> DeleteRuleAsync(string id, bool acceptLockout, FirewallClient client) =>
        ChangeAsync(async (ufw, state) =>
        {
            var old = Group(state).Find(r => r.Id == id);
            if (old == null) return new FirewallResult(409, RuleGone);

            var lines = LinesOf(old);
            var after = state with
            {
                V4 = state.V4.Except(lines).ToList(),
                V6 = state.V6.Except(lines).ToList()
            };
            if (!acceptLockout && await FindLockoutAsync(state, after, client) is { } lockout) return lockout;

            var audit = $"Règle supprimée : {Summary(old)}";
            foreach (var entry in new[] { old.V4, old.V6 }.OfType<Entry>())
            {
                if (await DeleteAsync(ufw, entry.First) is { } error) return new FirewallResult(500, error, audit);
            }
            return new FirewallResult(200, "Règle supprimée.", audit);
        });

    public Task<FirewallResult> SetActiveAsync(bool active, bool acceptLockout, FirewallClient client) =>
        ChangeAsync(async (ufw, state) =>
        {
            if (state.Active == active)
                return new FirewallResult(200, active ? "UFW est déjà actif." : "UFW est déjà inactif.");
            if (active && !acceptLockout &&
                await FindLockoutAsync(state, state with { Active = true }, client) is { } lockout) return lockout;

            var audit = active ? "Activation d'UFW" : "Désactivation d'UFW";
            var (code, output) = await RunAsync(ufw, active ? ["--force", "enable"] : ["disable"]);
            if (code != 0 || await IsActiveAsync(ufw) != active)
                return new FirewallResult(500, ErrorOf(output, active ? "UFW ne s'est pas activé." : "UFW ne s'est pas désactivé."), audit);
            return new FirewallResult(200, active ? "UFW est activé." : "UFW est désactivé.", audit);
        });

    private async Task<FirewallResult> ChangeAsync(Func<string, FirewallState, Task<FirewallResult>> change)
    {
        if (FindBinary("ufw") is not { } ufw)
            return new FirewallResult(400, "UFW n'est pas installé sur ce serveur.");
        await _lock.WaitAsync();
        try
        {
            return await change(ufw, await ReadStateAsync(ufw));
        }
        finally
        {
            _lock.Release();
        }
    }

    // UFW ne sait pas modifier une règle : la nouvelle est ajoutée à la place de l'ancienne, puis l'ancienne est supprimée.
    private async Task<FirewallResult> SaveRulesAsync(
        string ufw, FirewallState state, List<UfwRule> rules, Rule? old, FirewallRuleRequest request, FirewallClient client)
    {
        var after = state with { V4 = [.. state.V4], V6 = [.. state.V6] };
        var commands = new List<List<string>>();
        bool replaced = false, moved = false;

        foreach (var rule in rules)
        {
            var list = after.Rules(rule.V6);
            var same = list.FindIndex(r => r.SameTarget(rule));
            if (same >= 0)
            {
                if (list[same] == rule) continue;
                // Sans position : avec « insert » ou « prepend », UFW ignore une règle qui vise la même chose
                commands.Add(rule.ToArguments([], withComment: true));
                list[same] = rule;
                replaced = true;
            }
            else if (old == null && request.First)
            {
                commands.Add(rule.ToArguments(["prepend"], withComment: true));
                list.Insert(0, rule);
            }
            else
            {
                // « insert » compte les lignes, mais refuse une position au-delà du nombre de règles :
                // les deux diffèrent quand un profil d'application tient sur plusieurs lignes
                var position = old?.In(rule.V6) is { } entry ? list.IndexOf(entry.First) + 1 : list.Count;
                if (position < list.Count && position <= Entries(list).Count)
                {
                    var offset = rule.V6 ? Entries(after.V4).Count : 0;
                    commands.Add(rule.ToArguments(["insert", $"{offset + position}"], withComment: true));
                    list.Insert(position - 1, rule);
                }
                else
                {
                    moved |= position < list.Count;
                    commands.Add(rule.ToArguments([], withComment: true));
                    list.Add(rule);
                }
            }
        }

        var obsolete = old == null
            ? []
            : LinesOf(old).Where(line => !rules.Any(r => r.SameTarget(line))).ToList();
        foreach (var line in obsolete) after.Rules(line.V6).Remove(line);

        if (commands.Count == 0 && obsolete.Count == 0)
            return new FirewallResult(200, "Cette règle existe déjà : rien n'a changé.");
        if (!request.AcceptLockout && await FindLockoutAsync(state, after, client) is { } lockout) return lockout;

        var summary = Summary(new Rule("", ToEntry(rules, false), ToEntry(rules, true)));
        var audit = old == null ? $"Règle ajoutée : {summary}" : $"Règle modifiée : {Summary(old)} → {summary}";
        foreach (var command in commands)
        {
            var (code, output) = await RunAsync(ufw, command);
            if (code != 0 || output.Contains("Skipping", StringComparison.Ordinal))
                return new FirewallResult(500, ErrorOf(output, "UFW n'a pas enregistré la règle."), audit);
        }
        foreach (var line in obsolete)
        {
            if (await DeleteAsync(ufw, line) is { } error)
                return new FirewallResult(500, $"La nouvelle règle est ajoutée, mais l'ancienne est restée. {error}", audit);
        }

        if (old != null)
            return new FirewallResult(200, moved
                ? "Règle modifiée. UFW n'a pas pu garder sa place : elle est maintenant la dernière."
                : "Règle modifiée.", audit);
        return new FirewallResult(200, replaced
            ? "Une règle visait déjà ce port et cette source : elle a été remplacée, sans changer de place."
            : "Règle ajoutée.", audit);
    }

    private static Entry? ToEntry(List<UfwRule> rules, bool v6) =>
        rules.Find(r => r.V6 == v6) is { } rule ? new Entry([rule]) : null;

    private static async Task<string?> DeleteAsync(string ufw, UfwRule rule)
    {
        var (code, output) = await RunAsync(ufw, ["--force", .. rule.ToArguments(["delete"], withComment: false)]);
        return code != 0 || output.Contains("Could not delete", StringComparison.Ordinal)
            ? ErrorOf(output, "UFW n'a pas supprimé la règle.")
            : null;
    }

    private async Task<FirewallResult?> FindLockoutAsync(FirewallState before, FirewallState after, FirewallClient client)
    {
        var targets = (await FindSshPortsAsync()).Select(port => ("SSH", port)).ToList();
        if (client.PanelPort is { } panel) targets.Add(("Le panel", panel));
        var risks = FirewallLockout.Risks(before, after, targets, client.Ip);
        return risks.Count > 0 ? new FirewallResult(409, string.Join(' ', risks), Lockout: true) : null;
    }

    private static List<Entry> Entries(List<UfwRule> lines)
    {
        var entries = new List<Entry>();
        foreach (var line in lines)
        {
            var hasApp = line.App != "" || line.SourceApp != "";
            var entry = hasApp ? entries.Find(e => WithoutPorts(e.First) == WithoutPorts(line)) : null;
            if (entry != null) entry.Lines.Add(line);
            else entries.Add(new Entry([line]));
        }
        return entries;
    }

    private static UfwRule WithoutPorts(UfwRule rule) =>
        rule with
        {
            Protocol = "",
            Port = rule.App != "" ? "" : rule.Port,
            SourcePort = rule.SourceApp != "" ? "" : rule.SourcePort
        };

    private static List<Rule> Group(FirewallState state)
    {
        var v6Entries = Entries(state.V6);
        var rules = new List<Rule>();
        foreach (var v4 in Entries(state.V4))
        {
            var twin = v6Entries.Find(e => e.First.IsTwin(v4.First));
            if (twin != null) v6Entries.Remove(twin);
            rules.Add(new Rule(IdOf(v4, twin), v4, twin));
        }
        rules.AddRange(v6Entries.Select(v6 => new Rule(IdOf(null, v6), null, v6)));
        return rules;
    }

    private static List<UfwRule> LinesOf(Rule rule) => [.. rule.V4?.Lines ?? [], .. rule.V6?.Lines ?? []];

    private static string IdOf(params Entry?[] entries)
    {
        var text = string.Join('\n', entries.OfType<Entry>().SelectMany(e => e.Lines));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..20];
    }

    private static FirewallRuleInfo Describe(Rule rule)
    {
        var line = rule.Main.First;
        var ports = rule.Main.Lines.Select(l => l.Port).Where(p => p != "any").Distinct().ToList();
        var protocols = rule.Main.Lines.Select(l => l.Protocol).Distinct().ToList();
        return new FirewallRuleInfo
        {
            Id = rule.Id,
            Action = line.Action,
            Direction = line.Route ? "forward" : line.Direction,
            Port = ports.Count > 0 ? string.Join(',', ports) : null,
            Protocol = protocols.Count == 1 ? protocols[0] : "any",
            Source = line.AnySource ? null : line.Source,
            Family = rule.V4 != null && rule.V6 != null ? "both" : rule.V4 != null ? "v4" : "v6",
            Comment = line.Comment == "" ? null : line.Comment,
            App = line.App == "" ? null : line.App,
            Condition = line.Condition()
        };
    }

    private static string Summary(Rule rule)
    {
        var info = Describe(rule);
        var text = $"{info.Action} {(info.Direction == "in" ? "" : info.Direction + " ")}{info.Port ?? "tous les ports"}";
        if (info.Protocol != "any") text += $"/{info.Protocol}";
        if (info.App != null) text += $" ({info.App})";
        text += $" depuis {info.Source ?? "toutes les adresses"}";
        if (info.Condition != null) text += $", {info.Condition}";
        if (info.Family != "both") text += info.Family == "v4" ? ", IPv4" : ", IPv6";
        return info.Comment != null ? $"{text} — « {info.Comment} »" : text;
    }

    private static async Task<FirewallState> ReadStateAsync(string ufw)
    {
        var active = await IsActiveAsync(ufw);
        var ipv6 = ReadDefault("IPV6")?.Equals("yes", StringComparison.OrdinalIgnoreCase) ?? false;
        return new FirewallState(
            active, ipv6, ReadPolicy("DEFAULT_INPUT_POLICY", "deny"),
            ReadRules(UserRulesPath, false), ipv6 ? ReadRules(User6RulesPath, true) : []);
    }

    private static async Task<bool> IsActiveAsync(string ufw)
    {
        var (code, output) = await RunAsync(ufw, ["status"]);
        if (code != 0) throw new FirewallException(ErrorOf(output, "Impossible de lire l'état d'UFW."));
        return output.Split('\n').Any(l => l.Trim() == "Status: active");
    }

    private static List<UfwRule> ReadRules(string path, bool v6)
    {
        try
        {
            return File.Exists(path)
                ? File.ReadLines(path).Select(line => UfwRule.Parse(line, v6)).OfType<UfwRule>().ToList()
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new FirewallException($"Impossible de lire {path} : {ex.Message}");
        }
    }

    private static string? ReadDefault(string key)
    {
        try
        {
            return File.Exists(DefaultsPath)
                ? File.ReadLines(DefaultsPath)
                    .Where(l => l.StartsWith(key + "=", StringComparison.Ordinal))
                    .Select(l => l[(key.Length + 1)..].Trim().Trim('"', '\''))
                    .LastOrDefault()
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new FirewallException($"Impossible de lire {DefaultsPath} : {ex.Message}");
        }
    }

    private static string ReadPolicy(string key, string fallback) => ReadDefault(key)?.ToUpperInvariant() switch
    {
        "ACCEPT" => "allow",
        "DROP" => "deny",
        "REJECT" => "reject",
        _ => fallback
    };

    // La configuration peut avoir changé sans redémarrage de sshd : on protège ses ports et ceux réellement ouverts
    private async Task<List<int>> FindSshPortsAsync()
    {
        var ports = new SortedSet<int>();
        if (FindBinary("sshd") is { } sshd)
        {
            var (code, output) = await RunAsync(sshd, ["-T"]);
            ports.UnionWith(code == 0 ? ReadSshPorts(output.Split('\n')) : ReadSshConfigPorts());
        }

        var (_, listening) = await network.GetListeningPortsAsync();
        ports.UnionWith(listening
            .Where(p => p.Protocol.StartsWith("tcp") && !IsLoopback(p.LocalAddress) &&
                        (p.Process.StartsWith("sshd") || p.Process.StartsWith("dropbear")))
            .Select(p => p.Port));
        return [.. ports];
    }

    private static List<int> ReadSshConfigPorts()
    {
        var ports = new List<int>();
        try
        {
            var files = Directory.Exists(SshConfigPath + ".d")
                ? Directory.GetFiles(SshConfigPath + ".d", "*.conf").Append(SshConfigPath)
                : [SshConfigPath];
            foreach (var file in files.Where(File.Exists)) ports.AddRange(ReadSshPorts(File.ReadLines(file)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return ports.Count > 0 ? ports : [22];
    }

    private static List<int> ReadSshPorts(IEnumerable<string> lines) =>
        lines.Select(l => l.Split([' ', '\t', '='], StringSplitOptions.RemoveEmptyEntries))
            .Where(p => p.Length >= 2 && p[0].Equals("port", StringComparison.OrdinalIgnoreCase))
            .Select(p => int.TryParse(p[1], out var port) ? port : 0)
            .Where(port => port is > 0 and <= 65535)
            .ToList();

    private static bool IsLoopback(string address) =>
        IPAddress.TryParse(address.Trim('[', ']').Split('%')[0], out var ip) && IPAddress.IsLoopback(ip);

    private static async Task<string?> FindOtherFirewallAsync()
    {
        if (FindBinary("firewalld") == null || FindBinary("systemctl") is not { } systemctl) return null;
        var (code, _) = await RunAsync(systemctl, ["is-active", "--quiet", "firewalld"]);
        return code == 0 ? "firewalld" : null;
    }

    private static string? FindBinary(string name) =>
        BinaryDirectories.Select(dir => Path.Combine(dir, name)).FirstOrDefault(File.Exists);

    private static string ErrorOf(string output, string fallback)
    {
        var error = output.Split('\n').FirstOrDefault(l => l.StartsWith("ERROR:", StringComparison.Ordinal));
        return error == null ? fallback : $"{fallback} Réponse d'UFW : {error["ERROR:".Length..].Trim()}";
    }

    private static async Task<(int Code, string Output)> RunAsync(string file, IEnumerable<string> args)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.Environment["LC_ALL"] = "C";
        psi.Environment["PYTHONUTF8"] = "1";
        foreach (var arg in args) psi.ArgumentList.Add(arg);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var process = Process.Start(psi) ?? throw new FirewallException($"Impossible de lancer {file}.");
        process.StandardInput.Close();
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(cts.Token);
            var error = process.StandardError.ReadToEndAsync(cts.Token);
            await process.WaitForExitAsync(cts.Token);
            return (process.ExitCode, $"{await output}\n{await error}");
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new FirewallException("Le pare-feu n'a pas répondu en 30 secondes. Vérifiez son état avant de recommencer.");
        }
    }
}
