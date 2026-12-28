namespace Linux_Monitor_API.Models.Alerts;

public class AlertThresholds
{
    public double Cpu { get; set; } = 85;
    public double Memory { get; set; } = 90;
    public double Disk { get; set; } = 80;
    public double Temp { get; set; } = 75;
    public double DdosRxMbps { get; set; } = 1000;
    public int DdosSynConnections { get; set; } = 100;
    public bool NotifyDdos { get; set; } = true;
    public bool NotifyFailedServices { get; set; } = true;
}

public class SensitiveCommandRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Category { get; set; } = "Système";
    public string Pattern { get; set; } = "";
    public string Severity { get; set; } = "critical"; // "critical" | "warn"
    public bool Enabled { get; set; } = true;
    public bool IsRegex { get; set; } = false;
}

public class SensitiveCommandsConfig
{
    public bool Enabled { get; set; } = true;
    public bool MonitorAllAccounts { get; set; } = true;
    public List<string> Accounts { get; set; } = [];
    public List<SensitiveCommandRule> Rules { get; set; } = CreateDefaultRules();

    public static List<SensitiveCommandRule> CreateDefaultRules() =>
    [
        new() { Id = "rm-rf", Name = "Suppression récursive (rm -rf)", Category = "Destruction", Pattern = @"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\b", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "mkfs-dd", Name = "Formatage / écriture brute (mkfs, dd)", Category = "Destruction", Pattern = @"\b(mkfs(\.[a-z0-9]+)?|shred|wipefs|dd\s+if=)", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "passwd", Name = "Changement mot de passe (passwd / chpasswd)", Category = "Comptes & Droits", Pattern = @"\b(passwd|chpasswd)\b", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "user-mgmt", Name = "Gestion comptes (useradd / userdel / usermod)", Category = "Comptes & Droits", Pattern = @"\b(useradd|adduser|userdel|deluser|usermod)\b", Severity = "warn", Enabled = true, IsRegex = true },
        new() { Id = "visudo", Name = "Modification sudoers (visudo)", Category = "Comptes & Droits", Pattern = @"\b(visudo|/etc/sudoers)\b", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "chmod-777", Name = "Permissions ouvertes (chmod 777)", Category = "Comptes & Droits", Pattern = @"\bchmod\s+(?:-[a-zA-Z]{1,6}\s+){0,3}(0?777|a\+rwx)\b", Severity = "warn", Enabled = true, IsRegex = true },
        new() { Id = "sudo-su", Name = "Escalade shell root (sudo su / sudo -i)", Category = "Élévation", Pattern = @"\bsudo\s+(su\b|-i\b|-s\b|bash\b|sh\b)", Severity = "warn", Enabled = true, IsRegex = true },
        new() { Id = "ssh-keys", Name = "Modification clés SSH (authorized_keys)", Category = "Comptes & Droits", Pattern = "authorized_keys", Severity = "critical", Enabled = true, IsRegex = false },
        new() { Id = "curl-pipe-sh", Name = "Exécution distante (curl/wget | sh)", Category = "Réseau & Pare-feu", Pattern = @"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "firewall-off", Name = "Désactivation pare-feu (ufw / iptables)", Category = "Réseau & Pare-feu", Pattern = @"\b(ufw\s+disable|iptables\s+-F|nft\s+flush\s+ruleset)\b", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "stop-ssh", Name = "Arrêt service SSH / sécurité", Category = "Système", Pattern = @"\bsystemctl\s+(stop|disable)\s+(ssh|sshd|ufw|fail2ban|ssh-monitor)\b", Severity = "critical", Enabled = true, IsRegex = true },
        new() { Id = "power-action", Name = "Redémarrage / arrêt serveur", Category = "Système", Pattern = @"\b(reboot|shutdown|poweroff|init\s+[06])\b", Severity = "warn", Enabled = false, IsRegex = true }
    ];
}

public class DailyDigestConfig
{
    public bool Enabled { get; set; } = false;
    public string TimeZone { get; set; } = "Europe/Paris";
    public int Hour { get; set; } = 8;
    public int Minute { get; set; } = 0;
    public string? LastSentDate { get; set; }
}

public class TelegramChannelConfig
{
    public bool Enabled { get; set; } = false;
    public string BotToken { get; set; } = "";
    public string ChatId { get; set; } = "";
}

public class NtfyChannelConfig
{
    public bool Enabled { get; set; } = false;
    public string ServerUrl { get; set; } = "https://ntfy.sh";
    public string Topic { get; set; } = "";
    public string AccessToken { get; set; } = "";
}

public class GotifyChannelConfig
{
    public bool Enabled { get; set; } = false;
    public string ServerUrl { get; set; } = "";
    public string AppToken { get; set; } = "";
}

public class GenericWebhookChannelConfig
{
    public bool Enabled { get; set; } = false;
    public string Url { get; set; } = "";
    public string AuthHeader { get; set; } = "";
}

public class NotificationChannelsConfig
{
    public TelegramChannelConfig Telegram { get; set; } = new();
    public NtfyChannelConfig Ntfy { get; set; } = new();
    public GotifyChannelConfig Gotify { get; set; } = new();
    public GenericWebhookChannelConfig GenericWebhook { get; set; } = new();
}

public class AlertConfig
{
    public bool Enabled { get; set; } = false;
    public string DiscordWebhookUrl { get; set; } = "";
    public int CooldownMinutes { get; set; } = 5;
    public AlertThresholds Thresholds { get; set; } = new();
    public SensitiveCommandsConfig SensitiveCommands { get; set; } = new();
    public DailyDigestConfig DailyDigest { get; set; } = new();
    public NotificationChannelsConfig Channels { get; set; } = new();
}

public class TestWebhookRequest
{
    public string? DiscordWebhookUrl { get; set; }
}

public class TestChannelRequest
{
    /// <summary>telegram | ntfy | gotify | webhook</summary>
    public string Channel { get; set; } = "";
    public NotificationChannelsConfig? Channels { get; set; }
}

public class TestSensitiveCommandRequest
{
    public string Command { get; set; } = "";
    public string? Username { get; set; }
    public bool SendDiscord { get; set; } = false;
}
