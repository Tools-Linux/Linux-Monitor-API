namespace Linux_Monitor_API.Models.Alerts;

public class AlertThresholds
{
    public double Cpu { get; set; } = 85;
    public double Memory { get; set; } = 90;
    public double Disk { get; set; } = 80;
    public double Temp { get; set; } = 75;
    public bool NotifyFailedServices { get; set; } = true;
}

public class AlertConfig
{
    public bool Enabled { get; set; } = false;
    public string DiscordWebhookUrl { get; set; } = "";
    public int CooldownMinutes { get; set; } = 5;
    public AlertThresholds Thresholds { get; set; } = new();
}

public class TestWebhookRequest
{
    public string? DiscordWebhookUrl { get; set; }
}
