namespace Linux_Monitor_API.Models.Modules;

public class BackupRestoreConfig
{
    public bool Enabled { get; set; } = true;
    public List<string> Sources { get; set; } = [];
    public string Destination { get; set; } = "/var/backups/linux-monitor";
    public int Retention { get; set; } = 7;
    public string Schedule { get; set; } = "daily";
    public bool NotifyDiscord { get; set; }
    public string DiscordWebhookUrl { get; set; } = "";
}

public class BackupArchiveInfo
{
    public string Id { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public long SizeBytes { get; set; }
}

public class BackupRestoreDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public BackupRestoreConfig Config { get; set; } = new();
    public List<BackupArchiveInfo> Backups { get; set; } = [];
    public string TimerStatus { get; set; } = "unavailable";
}

public class BackupRestoreConfigRequest
{
    public bool Enabled { get; set; } = true;
    public List<string> Sources { get; set; } = [];
    public string Destination { get; set; } = "";
    public int Retention { get; set; }
    public string Schedule { get; set; } = "";
    public bool NotifyDiscord { get; set; }
    public string? DiscordWebhookUrl { get; set; }
}

public class BackupRestoreRequest
{
    public string BackupId { get; set; } = "";
}
