namespace Linux_Monitor_API.Models.Modules;

public class ModuleSummary
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Category { get; set; } = "";
    public string Repo { get; set; } = "";
    public string RepoUrl { get; set; } = "";
    public bool Installed { get; set; }
    public bool Running { get; set; }
    public string ServiceStatus { get; set; } = "not-installed"; // active | inactive | failed | not-installed
    public string? InstalledVersion { get; set; }
    public string? LatestVersion { get; set; }
    public bool UpdateAvailable { get; set; }
    public string ReleaseUrl { get; set; } = "";
    public bool Busy { get; set; }
    public string? BusyAction { get; set; }
    public string LastTaskState { get; set; } = "idle"; // idle | running | succeeded | failed
    public string LastTaskMessage { get; set; } = "";
    public string LastTaskLog { get; set; } = "";
}

public class SshMonitorConfig
{
    public string WebhookUrl { get; set; } = "";
    public List<string> Whitelist { get; set; } = [];
}

public class SshConnectedUser
{
    public string User { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Tty { get; set; } = "";
    public string Since { get; set; } = "";
    public string Duration { get; set; } = "";
}

public class SshMonitorStats
{
    public int WhitelistCount { get; set; }
    public int ActiveSessionsCount { get; set; }
    public int RecentAlertsCount { get; set; }
    public bool WebhookConfigured { get; set; }
}

public class SshMonitorDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public SshMonitorConfig Config { get; set; } = new();
    public SshMonitorStats Stats { get; set; } = new();
    public List<SshConnectedUser> ConnectedUsers { get; set; } = [];
    public List<string> RecentLogs { get; set; } = [];
}

public class SshMonitorConfigUpdateRequest
{
    public string? WebhookUrl { get; set; }
    public List<string>? Whitelist { get; set; }
}

public class WhitelistIpRequest
{
    public string Ip { get; set; } = "";
}

public class UpdateSchedulerConfig
{
    public bool Enabled { get; set; } = true;
    public string Schedule { get; set; } = "daily";
    public string Time { get; set; } = "03:00";
    public bool RebootIfRequired { get; set; } = true;
    public bool NotifyDiscord { get; set; }
    public string DiscordWebhookUrl { get; set; } = "";
}

public class UpdateSchedulerDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public UpdateSchedulerConfig Config { get; set; } = new();
    public string TimerStatus { get; set; } = "unavailable";
}

public class UpdateSchedulerConfigRequest
{
    public bool Enabled { get; set; }
    public string Schedule { get; set; } = "";
    public string Time { get; set; } = "";
    public bool RebootIfRequired { get; set; }
    public bool NotifyDiscord { get; set; }
    public string? DiscordWebhookUrl { get; set; }
}
