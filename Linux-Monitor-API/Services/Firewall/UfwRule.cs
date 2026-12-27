using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Firewall;

namespace Linux_Monitor_API.Services.Firewall;

/// <summary>
/// Une règle telle qu'UFW l'enregistre, sur sa ligne « ### tuple ### » de user.rules (IPv4) ou user6.rules (IPv6).
/// Ces lignes existent aussi quand UFW est inactif, alors que « ufw status » ne montre alors aucune règle.
/// </summary>
public record UfwRule
{
    private const string TuplePrefix = "### tuple ### ";
    private const string CommentPrefix = "comment=";

    public bool V6 { get; init; }
    public bool Route { get; init; }
    public string Action { get; init; } = "allow";
    public string Log { get; init; } = "";
    public string Protocol { get; init; } = "any";
    public string Port { get; init; } = "any";
    public string Destination { get; init; } = "";
    public string SourcePort { get; init; } = "any";
    public string Source { get; init; } = "";
    public string App { get; init; } = "";
    public string SourceApp { get; init; } = "";
    public string Direction { get; init; } = "in";
    public string InInterface { get; init; } = "";
    public string OutInterface { get; init; } = "";
    public string Comment { get; init; } = "";

    public static string Anywhere(bool v6) => v6 ? "::/0" : "0.0.0.0/0";

    public bool AnySource => Source.EndsWith("/0", StringComparison.Ordinal);
    public bool AnyDestination => Destination.EndsWith("/0", StringComparison.Ordinal);
    public bool Passes => Action is "allow" or "limit";

    public static UfwRule? Parse(string line, bool v6)
    {
        if (!line.StartsWith(TuplePrefix, StringComparison.Ordinal)) return null;
        var parts = line[TuplePrefix.Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();

        var comment = "";
        if (parts.Count > 0 && parts[^1].StartsWith(CommentPrefix, StringComparison.Ordinal))
        {
            try { comment = Encoding.UTF8.GetString(Convert.FromHexString(parts[^1][CommentPrefix.Length..])); }
            catch (FormatException) { }
            parts.RemoveAt(parts.Count - 1);
        }
        if (parts.Count is not (7 or 9)) return null;

        var route = parts[0].StartsWith("route:", StringComparison.Ordinal);
        var action = (route ? parts[0]["route:".Length..] : parts[0]).Split('_', 2);
        string inInterface = "", outInterface = "";
        foreach (var part in parts[^1].Split('!'))
        {
            if (part.StartsWith("in_", StringComparison.Ordinal)) inInterface = part[3..];
            else if (part.StartsWith("out_", StringComparison.Ordinal)) outInterface = part[4..];
        }
        string AppName(int index) =>
            parts.Count == 9 && parts[index] != "-" ? parts[index].Replace("%20", " ") : "";

        return new UfwRule
        {
            V6 = v6,
            Route = route,
            Action = action[0],
            Log = action.Length > 1 ? action[1] : "",
            Protocol = parts[1],
            Port = parts[2],
            Destination = parts[3],
            SourcePort = parts[4],
            Source = parts[5],
            App = AppName(6),
            SourceApp = AppName(7),
            Direction = parts[^1].StartsWith("out", StringComparison.Ordinal) ? "out" : "in",
            InInterface = inInterface,
            OutInterface = outInterface,
            Comment = comment
        };
    }

    /// <summary>UFW considère que c'est la même règle : il change l'action ou le commentaire sur place.</summary>
    public bool SameTarget(UfwRule other) =>
        this with { Action = "", Log = "", Comment = "" } == other with { Action = "", Log = "", Comment = "" };

    public bool IsTwin(UfwRule other) =>
        V6 != other.V6 && AnySource && AnyDestination && other.AnySource && other.AnyDestination &&
        this with { V6 = false, Source = "", Destination = "" } ==
        other with { V6 = false, Source = "", Destination = "" };

    // Les adresses sont toujours écrites en entier : « any » toucherait les deux versions d'IP
    public List<string> ToArguments(string[] command, bool withComment)
    {
        var args = new List<string>();
        if (Route) args.Add("route");
        args.AddRange(command);
        args.Add(Action);
        if (!Route) args.Add(Direction);
        if (InInterface != "") args.AddRange(Route ? ["in", "on", InInterface] : ["on", InInterface]);
        if (OutInterface != "") args.AddRange(Route ? ["out", "on", OutInterface] : ["on", OutInterface]);
        if (Log != "") args.Add(Log);
        args.AddRange(["from", Source]);
        if (SourceApp != "") args.AddRange(["app", SourceApp]);
        else if (SourcePort != "any") args.AddRange(["port", SourcePort]);
        args.AddRange(["to", Destination]);
        if (App != "") args.AddRange(["app", App]);
        else if (Port != "any") args.AddRange(["port", Port]);
        if (App == "" && SourceApp == "" && Protocol != "any") args.AddRange(["proto", Protocol]);
        if (withComment && Comment != "") args.AddRange(["comment", Comment]);
        return args;
    }

    public string? Condition()
    {
        var parts = new List<string>();
        if (InInterface != "") parts.Add($"interface {InInterface}");
        if (OutInterface != "") parts.Add($"sortie par {OutInterface}");
        if (!AnyDestination) parts.Add($"vers {Destination}");
        if (SourceApp != "") parts.Add($"port source {SourceApp}");
        else if (SourcePort != "any") parts.Add($"port source {SourcePort}");
        return parts.Count > 0 ? string.Join(", ", parts) : null;
    }
}

public static partial class UfwInput
{
    [GeneratedRegex(@"^\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?)*\z")]
    private static partial Regex PortsRegex();

    [GeneratedRegex(@"^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}\z")]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"^[0-9A-Fa-f:.]+\z")]
    private static partial Regex Ipv6Regex();

    [GeneratedRegex(@"^\d{1,3}\z")]
    private static partial Regex PrefixRegex();

    public static (List<UfwRule> Rules, string? Error) Read(FirewallRuleRequest request, bool ipv6)
    {
        if (request.Action is not ("allow" or "deny" or "reject" or "limit"))
            return ([], "Action inconnue : allow, deny, reject ou limit.");
        if (request.Protocol is not ("any" or "tcp" or "udp"))
            return ([], "Protocole inconnu : tcp, udp ou any.");

        var port = "any";
        if (!string.IsNullOrWhiteSpace(request.Port))
        {
            if (NormalizePorts(request.Port.Trim()) is not { } ports)
                return ([], "Port invalide : un port de 1 à 65535, une plage (6000:6007) ou une liste (80,443).");
            var numbers = ports.Split(',', ':').Length;
            if (numbers > 15)
                return ([], "UFW accepte 15 ports au maximum par règle (une plage compte pour 2).");
            if (numbers > 1 && request.Protocol == "any")
                return ([], "Pour une plage ou une liste de ports, choisissez TCP ou UDP.");
            port = ports;
        }

        var comment = request.Comment?.Trim() ?? "";
        if (comment.Length > 100 || comment.Contains('\'') || comment.Any(char.IsControl))
            return ([], "Commentaire invalide : 100 caractères au maximum, sans apostrophe droite.");

        var rule = new UfwRule { Action = request.Action, Protocol = request.Protocol, Port = port, Comment = comment };
        UfwRule For(bool v6, string source) =>
            rule with { V6 = v6, Source = source, Destination = UfwRule.Anywhere(v6) };

        if (string.IsNullOrWhiteSpace(request.Source))
        {
            if (port == "any") return ([], "Indiquez un port, une adresse source, ou les deux.");
            return (ipv6
                ? [For(false, UfwRule.Anywhere(false)), For(true, UfwRule.Anywhere(true))]
                : [For(false, UfwRule.Anywhere(false))], null);
        }

        if (NormalizeNetwork(request.Source.Trim()) is not { } network)
            return ([], "Adresse source invalide : une adresse IP ou un réseau, comme 192.168.1.0/24.");
        if (network.V6 && !ipv6)
            return ([], "IPv6 est désactivé dans la configuration d'UFW.");
        return ([For(network.V6, network.Text)], null);
    }

    // Même ordre qu'UFW, pour retrouver une règle déjà présente
    private static string? NormalizePorts(string text)
    {
        if (!PortsRegex().IsMatch(text)) return null;
        var ranges = text.Split(',').Select(part => part.Split(':').Select(int.Parse).ToArray()).ToList();
        if (ranges.Any(r => r.Any(p => p is < 1 or > 65535) || (r.Length == 2 && r[0] >= r[1]))) return null;
        return string.Join(',', ranges.OrderBy(r => r[0]).Select(r => string.Join(':', r)).Distinct());
    }

    private static (bool V6, string Text)? NormalizeNetwork(string text)
    {
        var parts = text.Split('/');
        var isV4 = Ipv4Regex().IsMatch(parts[0]);
        // IPAddress.TryParse seul accepte aussi « 1 » ou « 0x7f.1 »
        if (parts.Length > 2 || (!isV4 && !(parts[0].Contains(':') && Ipv6Regex().IsMatch(parts[0])))) return null;
        if (!IPAddress.TryParse(parts[0], out var address)) return null;

        var bits = isV4 ? 32 : 128;
        var prefix = bits;
        if (parts.Length == 2 && (!PrefixRegex().IsMatch(parts[1]) || (prefix = int.Parse(parts[1])) > bits)) return null;
        if (prefix == 0) return (!isV4, UfwRule.Anywhere(!isV4));
        if (prefix == bits) return (!isV4, address.ToString());
        return (!isV4, isV4 ? $"{Mask(address, prefix)}/{prefix}" : $"{address}/{prefix}");
    }

    public static IPAddress Mask(IPAddress address, int prefix)
    {
        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var kept = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - kept));
        }
        return new IPAddress(bytes);
    }

    public static bool NetworkContains(string network, string ip)
    {
        var parts = network.Split('/');
        if (!IPAddress.TryParse(parts[0], out var net) || !IPAddress.TryParse(ip, out var address) ||
            net.AddressFamily != address.AddressFamily) return false;
        var bits = net.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = parts.Length == 2 && int.TryParse(parts[1], out var p) ? p : bits;
        return Mask(net, prefix).Equals(Mask(address, prefix));
    }
}
