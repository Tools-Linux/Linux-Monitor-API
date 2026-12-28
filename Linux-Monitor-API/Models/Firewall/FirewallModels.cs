namespace Linux_Monitor_API.Models.Firewall;

public class FirewallRuleInfo
{
    public string Id { get; set; } = "";
    public string Action { get; set; } = "";
    public string Direction { get; set; } = "in";
    public string? Port { get; set; }
    public string Protocol { get; set; } = "any";
    public string? Source { get; set; }
    public string Family { get; set; } = "both";
    public string? Comment { get; set; }
    public string? App { get; set; }
    public string? Condition { get; set; }
}

public class FirewallSnapshot
{
    public bool Installed { get; set; }
    public bool Active { get; set; }
    public string? OtherFirewall { get; set; }
    public string? Version { get; set; }
    public bool Ipv6 { get; set; }
    public string DefaultIncoming { get; set; } = "deny";
    public string DefaultOutgoing { get; set; } = "allow";
    public List<int> SshPorts { get; set; } = [];
    public int? PanelPort { get; set; }
    public string? ClientIp { get; set; }
    public List<FirewallRuleInfo> Rules { get; set; } = [];
}

public class FirewallRuleRequest
{
    public string? Action { get; set; }
    public string? Port { get; set; }
    public string? Protocol { get; set; }
    public string? Source { get; set; }
    public string? Comment { get; set; }
    public bool First { get; set; }
    public bool AcceptLockout { get; set; }
}

public class FirewallConfirmRequest
{
    public bool AcceptLockout { get; set; }
}

public record FirewallClient(string? Ip, int? PanelPort);

/// <param name="Audit">Null quand rien n'a été tenté sur le serveur.</param>
public record FirewallResult(int StatusCode, string Message, string? Audit = null, bool Lockout = false)
{
    public bool Ok => StatusCode == 200;
}
