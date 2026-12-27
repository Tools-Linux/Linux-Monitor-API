namespace Linux_Monitor_API.Services.Firewall;

public record FirewallState(bool Active, bool Ipv6, string DefaultIncoming, List<UfwRule> V4, List<UfwRule> V6)
{
    public List<UfwRule> Rules(bool v6) => v6 ? V6 : V4;
}

/// <summary>
/// Repère un changement qui couperait SSH ou le panel. Même logique que src/lib/firewall.ts dans le Dashboard :
/// modifier les deux ensemble, sinon l'avertissement affiché et le refus de l'API ne correspondent plus.
/// </summary>
public static class FirewallLockout
{
    private enum Level { Open, Limited, Blocked }

    private record Access(Level Level, List<UfwRule> Allowed, List<UfwRule> Denied);

    public static List<string> Risks(
        FirewallState before, FirewallState after, IEnumerable<(string Name, int Port)> targets, string? clientIp)
    {
        var risks = new List<string>();
        foreach (var (name, port) in targets)
        {
            var v4 = DescribeLoss(PortAccess(before, port, false), PortAccess(after, port, false), clientIp);
            var v6 = before.Ipv6
                ? DescribeLoss(PortAccess(before, port, true), PortAccess(after, port, true), clientIp)
                : v4;
            if (v4 == v6)
            {
                if (v4 != null) risks.Add($"{name} (port {port}) {v4}.");
                continue;
            }
            if (v4 != null) risks.Add($"{name} (port {port}) {v4} (IPv4).");
            if (v6 != null) risks.Add($"{name} (port {port}) {v6} (IPv6).");
        }
        return risks;
    }

    // La première règle qui correspond l'emporte, puis la politique par défaut
    private static Access PortAccess(FirewallState state, int port, bool v6)
    {
        List<UfwRule> allowed = [], denied = [];
        Access End(bool open) =>
            new(open ? Level.Open : allowed.Count > 0 ? Level.Limited : Level.Blocked, allowed, denied);

        if (!state.Active) return End(true);
        foreach (var rule in state.Rules(v6))
        {
            if (rule.Route || rule.Direction != "in" || !CoversPort(rule, port)) continue;
            if (rule.AnySource && rule.Condition() == null) return End(rule.Passes);
            (rule.Passes ? allowed : denied).Add(rule);
        }
        return End(state.DefaultIncoming == "allow");
    }

    private static bool CoversPort(UfwRule rule, int port)
    {
        if (rule.Protocol is not ("any" or "tcp")) return false;
        return rule.Port == "any" || rule.Port.Split(',').Any(part =>
        {
            var range = part.Split(':');
            return int.TryParse(range[0], out var from) && int.TryParse(range[^1], out var to) &&
                   port >= from && port <= to;
        });
    }

    private static string Who(UfwRule rule) =>
        string.Join(' ', new[] { rule.AnySource ? null : rule.Source, rule.Condition() }.Where(s => s != null));

    private static string? DescribeLoss(Access before, Access after, string? clientIp)
    {
        if (after.Level == Level.Blocked)
            return before.Level == Level.Blocked ? null : "ne sera plus joignable";
        if (after.Level == Level.Limited && before.Level == Level.Open)
            return $"ne sera plus joignable que depuis {string.Join(", ", after.Allowed.Select(Who))}";

        var lost = before.Allowed.Select(Who).Except(after.Allowed.Select(Who)).ToList();
        if (after.Level == Level.Limited && lost.Count > 0)
            return $"ne sera plus joignable depuis {string.Join(", ", lost)}";

        var alreadyDenied = before.Denied.Select(Who).ToHashSet();
        var mayBeClient = after.Denied.Any(rule =>
            !alreadyDenied.Contains(Who(rule)) &&
            (clientIp == null || rule.AnySource || UfwInput.NetworkContains(rule.Source, clientIp)));
        return mayBeClient ? "peut ne plus être joignable depuis votre adresse" : null;
    }
}
