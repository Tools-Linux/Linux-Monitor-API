using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Alerts;
using Linux_Monitor_API.Models.Network;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.History;
using Linux_Monitor_API.Services.Information;
using Linux_Monitor_API.Services.Version;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Modules;
using Linux_Monitor_API.Services.Services;
using Linux_Monitor_API.Services.SystemUpdates;
using Linux_Monitor_API.Services.Network;

namespace Linux_Monitor_API.Services.Alerts;

public class DiscordAlertService : BackgroundService
{
    private const int MaxSensitiveRules = 60;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private static readonly Regex SafeRuleIdRegex = new(@"^[a-zA-Z0-9_-]{1,40}$", RegexOptions.Compiled);

    private readonly object _configLock = new();
    private readonly string _configPath;
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromSeconds(10) };
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastSent = new();

    private readonly CpuServices _cpuServices;
    private readonly MemoryServices _memoryServices;
    private readonly DiskServices _diskServices;
    private readonly ServicesManager _servicesManager;
    private readonly MetricsHistoryService _historyService;
    private readonly SystemUpdatesService _updatesService;
    private readonly NetworkServices _networkServices;
    private readonly ModulesService _modulesService;
    private readonly AuditService _auditService;
    private readonly InformationServices _infoService;
    private readonly VersionService _versionService;
    private readonly IServiceProvider _serviceProvider;
    private readonly ConcurrentDictionary<string, string> _notifiedVersions = new(StringComparer.Ordinal);
    private volatile bool _diskAlertNotified;

    private AlertConfig _config;

    public DiscordAlertService(
        CpuServices cpuServices,
        MemoryServices memoryServices,
        DiskServices diskServices,
        ServicesManager servicesManager,
        MetricsHistoryService historyService,
        SystemUpdatesService updatesService,
        NetworkServices networkServices,
        ModulesService modulesService,
        AuditService auditService,
        InformationServices infoService,
        VersionService versionService,
        IServiceProvider serviceProvider)
    {
        _cpuServices = cpuServices;
        _memoryServices = memoryServices;
        _diskServices = diskServices;
        _servicesManager = servicesManager;
        _historyService = historyService;
        _updatesService = updatesService;
        _networkServices = networkServices;
        _modulesService = modulesService;
        _auditService = auditService;
        _infoService = infoService;
        _versionService = versionService;
        _serviceProvider = serviceProvider;

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        AuthService.TrySetRestrictiveDirPermissions(dataDir);
        _configPath = Path.Combine(dataDir, "alerts.json");
        _config = LoadConfig();
    }

    public AlertConfig GetConfig()
    {
        lock (_configLock)
        {
            return CloneConfig(_config);
        }
    }

    public (bool Ok, string Message, AlertConfig Config) UpdateConfig(AlertConfig incoming)
    {
        var url = (incoming.DiscordWebhookUrl ?? "").Trim();
        if (!string.IsNullOrEmpty(url) && !IsValidDiscordWebhookUrl(url))
        {
            return (false, "URL de webhook Discord invalide (attendu: https://discord.com/api/webhooks/...).", GetConfig());
        }

        // Validation des règles de commandes sensibles
        var incomingSensitive = incoming.SensitiveCommands ?? new SensitiveCommandsConfig();
        var rawRules = incomingSensitive.Rules ?? [];
        if (rawRules.Count > MaxSensitiveRules)
            return (false, $"Maximum {MaxSensitiveRules} règles de commandes sensibles autorisées.", GetConfig());

        var validatedRules = new List<SensitiveCommandRule>();
        var usedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < rawRules.Count; i++)
        {
            var r = rawRules[i];
            var name = (r.Name ?? "").Trim();
            var pattern = (r.Pattern ?? "").Trim();
            var category = string.IsNullOrWhiteSpace(r.Category) ? "Personnalisé" : r.Category.Trim();
            var severity = r.Severity?.ToLowerInvariant() is "critical" or "warn" ? r.Severity.ToLowerInvariant() : "warn";

            if (string.IsNullOrWhiteSpace(name) || name.Length > 80)
                return (false, $"Règle #{i + 1} : le nom doit contenir entre 1 et 80 caractères.", GetConfig());

            if (pattern.Length < 2 || pattern.Length > 120)
                return (false, $"Règle « {name} » : le motif doit contenir entre 2 et 120 caractères.", GetConfig());

            if (category.Length > 40)
                category = category[..40];

            if (r.IsRegex)
            {
                if (!TryValidateSafeRegex(pattern, out var regexErr))
                    return (false, $"Règle « {name} » : expression régulière invalide ({regexErr}).", GetConfig());
            }

            var id = (r.Id ?? "").Trim();
            if (string.IsNullOrWhiteSpace(id) || !SafeRuleIdRegex.IsMatch(id) || !usedIds.Add(id))
            {
                id = $"rule-{Guid.NewGuid().ToString("N")[..8]}";
                usedIds.Add(id);
            }

            validatedRules.Add(new SensitiveCommandRule
            {
                Id = id,
                Name = name,
                Category = category,
                Pattern = pattern,
                Severity = severity,
                Enabled = r.Enabled,
                IsRegex = r.IsRegex
            });
        }

        var validatedAccounts = (incomingSensitive.Accounts ?? [])
            .Select(a => (a ?? "").Trim())
            .Where(a => !string.IsNullOrWhiteSpace(a) && a.Length <= 32)
            .Distinct(StringComparer.Ordinal)
            .Take(50)
            .ToList();

        var incomingDigest = incoming.DailyDigest ?? new DailyDigestConfig();
        var digestTz = string.IsNullOrWhiteSpace(incomingDigest.TimeZone)
            ? "Europe/Paris"
            : incomingDigest.TimeZone.Trim();

        if (digestTz.Length > 64 || !IsValidTimeZone(digestTz))
            return (false, $"Fuseau horaire invalide : « {digestTz} ».", GetConfig());

        var incomingChannels = incoming.Channels ?? new NotificationChannelsConfig();
        var tg = incomingChannels.Telegram ?? new TelegramChannelConfig();
        var ntfy = incomingChannels.Ntfy ?? new NtfyChannelConfig();
        var gotify = incomingChannels.Gotify ?? new GotifyChannelConfig();
        var gw = incomingChannels.GenericWebhook ?? new GenericWebhookChannelConfig();

        var ntfyUrl = string.IsNullOrWhiteSpace(ntfy.ServerUrl) ? "https://ntfy.sh" : ntfy.ServerUrl.Trim().TrimEnd('/');
        if (ntfy.Enabled && (!IsValidHttpUrl(ntfyUrl) || string.IsNullOrWhiteSpace(ntfy.Topic)))
            return (false, "ntfy : indiquez une URL de serveur valide et un nom de topic.", GetConfig());

        var gotifyUrl = (gotify.ServerUrl ?? "").Trim().TrimEnd('/');
        if (gotify.Enabled && (!IsValidHttpUrl(gotifyUrl) || string.IsNullOrWhiteSpace(gotify.AppToken)))
            return (false, "Gotify : indiquez une URL de serveur valide et un jeton d'application.", GetConfig());

        var gwUrl = (gw.Url ?? "").Trim();
        if (gw.Enabled && !IsValidHttpUrl(gwUrl))
            return (false, "Webhook générique : indiquez une URL HTTP/HTTPS valide.", GetConfig());

        if (tg.Enabled && (string.IsNullOrWhiteSpace(tg.BotToken) || string.IsNullOrWhiteSpace(tg.ChatId)))
            return (false, "Telegram : indiquez un Bot Token et un Chat ID.", GetConfig());

        lock (_configLock)
        {
            var sanitized = new AlertConfig
            {
                Enabled = incoming.Enabled,
                DiscordWebhookUrl = url,
                CooldownMinutes = Math.Clamp(incoming.CooldownMinutes, 1, 1440),
                Channels = new NotificationChannelsConfig
                {
                    Telegram = new TelegramChannelConfig
                    {
                        Enabled = tg.Enabled,
                        BotToken = (tg.BotToken ?? "").Trim(),
                        ChatId = (tg.ChatId ?? "").Trim()
                    },
                    Ntfy = new NtfyChannelConfig
                    {
                        Enabled = ntfy.Enabled,
                        ServerUrl = ntfyUrl,
                        Topic = (ntfy.Topic ?? "").Trim().TrimStart('/'),
                        AccessToken = (ntfy.AccessToken ?? "").Trim()
                    },
                    Gotify = new GotifyChannelConfig
                    {
                        Enabled = gotify.Enabled,
                        ServerUrl = gotifyUrl,
                        AppToken = (gotify.AppToken ?? "").Trim()
                    },
                    GenericWebhook = new GenericWebhookChannelConfig
                    {
                        Enabled = gw.Enabled,
                        Url = gwUrl,
                        AuthHeader = (gw.AuthHeader ?? "").Trim()
                    }
                },
                Thresholds = new AlertThresholds
                {
                    Cpu = Math.Clamp(incoming.Thresholds?.Cpu ?? 85, 10, 100),
                    Memory = Math.Clamp(incoming.Thresholds?.Memory ?? 90, 10, 100),
                    Disk = Math.Clamp(incoming.Thresholds?.Disk ?? 80, 10, 100),
                    Temp = Math.Clamp(incoming.Thresholds?.Temp ?? 75, 30, 120),
                    DdosRxMbps = Math.Clamp(incoming.Thresholds?.DdosRxMbps ?? 1000, 10, 100000),
                    DdosSynConnections = Math.Clamp(incoming.Thresholds?.DdosSynConnections ?? 100, 10, 100000),
                    NotifyDdos = incoming.Thresholds?.NotifyDdos ?? true,
                    NotifyFailedServices = incoming.Thresholds?.NotifyFailedServices ?? true
                },
                SensitiveCommands = new SensitiveCommandsConfig
                {
                    Enabled = incomingSensitive.Enabled,
                    MonitorAllAccounts = incomingSensitive.MonitorAllAccounts,
                    Accounts = validatedAccounts,
                    Rules = validatedRules
                },
                DailyDigest = new DailyDigestConfig
                {
                    Enabled = incomingDigest.Enabled,
                    TimeZone = digestTz,
                    Hour = Math.Clamp(incomingDigest.Hour, 0, 23),
                    Minute = Math.Clamp(incomingDigest.Minute, 0, 59),
                    LastSentDate = _config.DailyDigest?.LastSentDate
                }
            };

            _config = sanitized;
            SaveConfig(_config);
        }

        return (true, "Configuration des alertes et règles enregistrée.", GetConfig());
    }

    public async Task<(bool Ok, string Message)> SendTestEmbedAsync(string? overrideWebhookUrl = null)
    {
        var cfg = GetConfig();
        var webhookUrl = string.IsNullOrWhiteSpace(overrideWebhookUrl)
            ? cfg.DiscordWebhookUrl
            : overrideWebhookUrl.Trim();

        if (!IsValidDiscordWebhookUrl(webhookUrl))
            return (false, "Veuillez saisir une URL de webhook Discord valide.");

        var cpu = await _cpuServices.Get();
        var mem = await _memoryServices.GetAsync();
        var disk = await _diskServices.Get();

        var embed = new
        {
            username = "Linux-Monitor",
            embeds = new[]
            {
                new
                {
                    title = "Test de connexion Linux-Monitor",
                    description = $"Le webhook Discord est bien configuré pour le serveur **{cpu.Host}**.",
                    color = 0x10B981,
                    fields = new object[]
                    {
                        new { name = "CPU", value = $"{cpu.Usage:F1}% ({cpu.Core} cœurs)", inline = true },
                        new { name = "RAM", value = $"{mem.Usage:F1}% ({mem.UsedGb:F1}/{mem.TotalGb:F1} GB)", inline = true },
                        new { name = "Disque", value = $"{disk.Usage:F1}% ({disk.UsedGb:F1}/{disk.TotalGb:F1} GB)", inline = true },
                        new { name = "OS", value = cpu.Os, inline = false }
                    },
                    footer = new { text = "Linux-Monitor • Alerte de test" },
                    timestamp = DateTimeOffset.UtcNow.ToString("O")
                }
            }
        };

        return await PostToDiscordAsync(webhookUrl, embed);
    }

    public async Task<(bool Ok, string Message)> SendPowerActionEmbedAsync(
        string action,
        string actor,
        string ip,
        CancellationToken ct = default)
    {
        var cfg = GetConfig();
        if (!IsValidDiscordWebhookUrl(cfg.DiscordWebhookUrl) && !HasAnyExtraChannel(cfg))
            return (false, "Aucun canal de notification configuré.");

        var host = Environment.MachineName;
        var isShutdown = action.Equals("shutdown", StringComparison.OrdinalIgnoreCase);
        var title = isShutdown
            ? $"[CRITIQUE] Arrêt du serveur déclenché — {host}"
            : $"[ATTENTION] Redémarrage du serveur déclenché — {host}";
        var desc = isShutdown
            ? $"Un arrêt complet de **{host}** a été demandé depuis le panel Linux-Monitor."
            : $"Un redémarrage de **{host}** a été demandé depuis le panel Linux-Monitor.";

        var payload = new
        {
            username = "Linux-Monitor • Sécurité",
            embeds = new[]
            {
                new
                {
                    title,
                    description = desc,
                    color = isShutdown ? 0xEF4444 : 0xF59E0B,
                    fields = new object[]
                    {
                        new { name = "Action", value = isShutdown ? "Extinction (poweroff)" : "Redémarrage (reboot)", inline = true },
                        new { name = "Administrateur", value = $"`{actor}`", inline = true },
                        new { name = "Adresse IP", value = $"`{ip}`", inline = true }
                    },
                    footer = new { text = $"Linux-Monitor • Action d'alimentation ({host})" },
                    timestamp = DateTimeOffset.UtcNow.ToString("O")
                }
            }
        };

        return await PostToDiscordAsync(cfg.DiscordWebhookUrl, payload, ct);
    }

    /// <summary>
    /// Envoie un embed Discord (et vers tous les autres canaux actifs) pour un module (System Updates, Speedtest, Backup, Cleaner, Ops Log).
    /// Si overrideWebhookUrl est renseigné, il est utilisé en priorité ; sinon le webhook global du panel est utilisé.
    /// </summary>
    public async Task<(bool Ok, string Message)> SendModuleEmbedAsync(
        string moduleName,
        string title,
        string description,
        int color,
        object[]? fields = null,
        string? overrideWebhookUrl = null,
        CancellationToken ct = default,
        string? imageUrl = null,
        byte[]? imageBytes = null,
        string imageFileName = "chart.png")
    {
        var cfg = GetConfig();
        var targetWebhook = !string.IsNullOrWhiteSpace(overrideWebhookUrl)
            ? overrideWebhookUrl.Trim()
            : cfg.DiscordWebhookUrl;

        if (!IsValidDiscordWebhookUrl(targetWebhook) && !HasAnyExtraChannel(cfg))
            return (false, "Aucun canal de notification configuré (ni Discord, ni Telegram/ntfy/Gotify/Webhook).");

        var host = Environment.MachineName;
        var safeFileName = string.IsNullOrWhiteSpace(imageFileName) ? "chart.png" : imageFileName;
        var embed = new Dictionary<string, object?>
        {
            ["title"] = title,
            ["description"] = description,
            ["color"] = color,
            ["fields"] = fields ?? Array.Empty<object>(),
            ["footer"] = new { text = $"Linux-Monitor • {moduleName} ({host})" },
            ["timestamp"] = DateTimeOffset.UtcNow.ToString("O")
        };

        if (imageBytes is { Length: > 0 })
            embed["image"] = new { url = $"attachment://{safeFileName}" };
        else if (!string.IsNullOrWhiteSpace(imageUrl) && IsValidHttpUrl(imageUrl))
            embed["image"] = new { url = imageUrl };

        var payload = new
        {
            username = $"Linux-Monitor • {moduleName}",
            embeds = new[] { embed }
        };

        return await PostToDiscordAsync(targetWebhook, payload, ct, imageBytes, safeFileName);
    }

    public async Task<(bool Ok, string Message)> SendNodeStatusEmbedAsync(
        string nodeName,
        string group,
        string nodeUrl,
        bool isOnline,
        string? detail,
        int? latencyMs = null,
        TimeSpan? downtime = null,
        CancellationToken ct = default)
    {
        var cfg = GetConfig();
        if (!cfg.Enabled || !HasAnyConfiguredChannel(cfg))
            return (false, "Alertes désactivées ou aucun canal configuré.");

        var masterHost = Environment.MachineName;
        var title = isOnline
            ? $"🟢 Node de retour en ligne — {nodeName}"
            : $"🔴 Node hors ligne — {nodeName}";
        var desc = isOnline
            ? $"Le node **{nodeName}** ({group}) répond de nouveau depuis le Master `{masterHost}`."
            : $"Le node **{nodeName}** ({group}) ne répond plus depuis le Master `{masterHost}`.";

        var fields = new List<object>
        {
            new { name = "Node", value = $"`{nodeName}`", inline = true },
            new { name = "Groupe", value = $"`{group}`", inline = true },
            new { name = "Statut", value = isOnline ? "En ligne" : "Hors ligne", inline = true },
            new { name = "Adresse", value = $"`{nodeUrl}`", inline = false }
        };

        if (isOnline && latencyMs.HasValue)
            fields.Add(new { name = "Latence", value = $"`{latencyMs.Value} ms`", inline = true });

        if (isOnline && downtime.HasValue)
        {
            var mins = Math.Max(1, (int)Math.Round(downtime.Value.TotalMinutes));
            fields.Add(new { name = "Durée d'indisponibilité", value = mins >= 60 ? $"{mins / 60}h {mins % 60}min" : $"{mins} min", inline = true });
        }

        if (!isOnline && !string.IsNullOrWhiteSpace(detail))
            fields.Add(new { name = "Diagnostic", value = detail.Length > 200 ? detail[..200] : detail, inline = false });

        var payload = new
        {
            username = "Linux-Monitor • Multi-Node",
            embeds = new[]
            {
                new
                {
                    title,
                    description = desc,
                    color = isOnline ? 0x10B981 : 0xEF4444,
                    fields = fields.ToArray(),
                    footer = new { text = $"Linux-Monitor Multi-Node • Master {masterHost}" },
                    timestamp = DateTimeOffset.UtcNow.ToString("O")
                }
            }
        };

        return await PostToDiscordAsync(cfg.DiscordWebhookUrl, payload, ct);
    }

    public async Task<(bool Ok, string Message)> SendSensitiveCommandEmbedAsync(
        string username,
        string source,
        string redactedCommand,
        SensitiveCommandRule rule,
        CancellationToken ct = default)
    {
        var cfg = GetConfig();
        if (!IsValidDiscordWebhookUrl(cfg.DiscordWebhookUrl) && !HasAnyExtraChannel(cfg))
            return (false, "Aucun canal de notification configuré.");

        var host = Environment.MachineName;
        var isCritical = rule.Severity.Equals("critical", StringComparison.OrdinalIgnoreCase);
        var color = isCritical ? 0xEF4444 : 0xF59E0B;
        var badge = isCritical ? "CRITIQUE" : "ATTENTION";
        var displayCmd = redactedCommand.Length > 350 ? redactedCommand[..350] + "…" : redactedCommand;
        displayCmd = displayCmd.Replace("```", "'''");

        var payload = new
        {
            username = "Linux-Monitor • Sécurité",
            embeds = new[]
            {
                new
                {
                    title = $"[{badge}] Commande sensible détectée — {host}",
                    description = $"Le compte **`{username}`** a exécuté une commande correspondant à la règle **{rule.Name}**.",
                    color,
                    fields = new object[]
                    {
                        new { name = "Compte Linux", value = $"`{username}`", inline = true },
                        new { name = "Source", value = $"`{source}`", inline = true },
                        new { name = "Catégorie", value = rule.Category, inline = true },
                        new { name = "Commande (secrets masqués)", value = $"```bash\n{displayCmd}\n```", inline = false },
                        new { name = "Règle déclenchée", value = $"{rule.Name} (`{rule.Pattern}`)", inline = false }
                    },
                    footer = new { text = $"Linux-Monitor • Surveillance des commandes ({host})" },
                    timestamp = DateTimeOffset.UtcNow.ToString("O")
                }
            }
        };

        return await PostToDiscordAsync(cfg.DiscordWebhookUrl, payload, ct);
    }

    public async Task<(bool Ok, string Message)> SendDailyDigestAsync(
        bool manual = false,
        string? overrideWebhookUrl = null,
        CancellationToken ct = default)
    {
        var cfg = GetConfig();
        var webhookUrl = string.IsNullOrWhiteSpace(overrideWebhookUrl)
            ? cfg.DiscordWebhookUrl
            : overrideWebhookUrl.Trim();

        if (!IsValidDiscordWebhookUrl(webhookUrl) && !HasAnyExtraChannel(cfg))
            return (false, "Veuillez configurer au moins un canal de notification (Discord, Telegram, ntfy, Gotify ou Webhook).");

        var cpu = await _cpuServices.Get();
        var mem = await _memoryServices.GetAsync();
        var disk = await _diskServices.Get();
        var stats24h = _historyService.GetLast24hStats();
        var audit24h = _auditService.GetStatsLast24h();
        var updates = await _updatesService.GetUpdatesAsync(forceRefresh: false);

        string sshField;
        try
        {
            var ssh = await _modulesService.GetSshMonitorDetailsAsync(forceRefresh: false);
            if (!ssh.Summary.Installed)
                sshField = "Non installé";
            else
                sshField = $"{(ssh.Summary.Running ? "Actif" : "Arrêté")} • {ssh.Stats.ActiveSessionsCount} session(s) • {ssh.Stats.RecentAlertsCount} alerte(s)";
        }
        catch
        {
            sshField = "Indisponible";
        }

        string uptimeStr = "—";
        try
        {
            var infoObj = await _infoService.Get();
            var timeProp = infoObj.GetType().GetProperty("time");
            uptimeStr = timeProp?.GetValue(infoObj)?.ToString() ?? "—";
        }
        catch { }

        var updatesField = !updates.Supported
            ? "apt non disponible"
            : updates.TotalCount == 0
                ? "Système à jour (0 paquet)"
                : $"{updates.TotalCount} paquet(s) ({updates.SecurityCount} sécurité)";

        var hasAttention = updates.SecurityCount > 0 || audit24h.FailedLogins > 0 || audit24h.SensitiveCommands > 0 || disk.Usage >= 85;
        var color = hasAttention ? 0xF59E0B : 0x3B82F6;

        var cpuSummary = stats24h.SampleCount > 0
            ? $"Actuel : **{cpu.Usage:F1}%**\nMoy. 24h : {stats24h.AvgCpu:F1}% • Pic : **{stats24h.MaxCpu:F1}%**"
            : $"Actuel : **{cpu.Usage:F1}%**";

        var ramSummary = stats24h.SampleCount > 0
            ? $"Actuel : **{mem.Usage:F1}%** ({mem.UsedGb:F1}/{mem.TotalGb:F1} GB)\nMoy. 24h : {stats24h.AvgMem:F1}% • Pic : **{stats24h.MaxMem:F1}%**"
            : $"Actuel : **{mem.Usage:F1}%** ({mem.UsedGb:F1}/{mem.TotalGb:F1} GB)";

        var diskPrediction = _historyService.GetDiskPrediction(disk.Usage, disk.TotalGb, disk.UsedGb, disk.FreeGb);
        var diskSummary = $"**{disk.FreeGb:F1} GB libres** sur {disk.TotalGb:F1} GB ({disk.Usage:F1}% utilisé)";
        if (diskPrediction.Status == "filling" && diskPrediction.DaysUntilFull.HasValue && diskPrediction.DaysUntilFull.Value <= 30)
        {
            diskSummary += $"\nPrédiction : plein dans **~{diskPrediction.DaysUntilFull.Value:F0} jour(s)** (+{diskPrediction.DailyGrowthGb:F2} GB/j)";
        }

        var securitySummary = $"Échecs connexion panel (24h) : **{audit24h.FailedLogins}**\nCommandes sensibles (24h) : **{audit24h.SensitiveCommands}**\nActions services/modules : **{audit24h.ServiceActions + audit24h.ModuleActions}**";

        var payload = new
        {
            username = "Linux-Monitor • Rapport Quotidien",
            embeds = new[]
            {
                new
                {
                    title = $"Rapport quotidien serveur — {cpu.Host}",
                    description = $"Synthèse des dernières 24h pour **{cpu.Host}** ({cpu.Os}).",
                    color,
                    fields = new object[]
                    {
                        new { name = "Uptime", value = uptimeStr, inline = true },
                        new { name = "Load Average", value = $"`{cpu.Load[0]:F2} {cpu.Load[1]:F2} {cpu.Load[2]:F2}`", inline = true },
                        new { name = "Mises à jour Linux (apt)", value = updatesField, inline = true },
                        new { name = "CPU (24h)", value = cpuSummary, inline = true },
                        new { name = "RAM (24h)", value = ramSummary, inline = true },
                        new { name = "Espace disque", value = diskSummary, inline = false },
                        new { name = "SSH-Monitor", value = sshField, inline = true },
                        new { name = "Sécurité & Audit (24h)", value = securitySummary, inline = true }
                    },
                    footer = new
                    {
                        text = manual
                            ? $"Linux-Monitor • Rapport manuel ({cfg.DailyDigest.TimeZone})"
                            : $"Linux-Monitor • Rapport quotidien ({cfg.DailyDigest.Hour:00}:{cfg.DailyDigest.Minute:00} {cfg.DailyDigest.TimeZone})"
                    },
                    timestamp = DateTimeOffset.UtcNow.ToString("O")
                }
            }
        };

        var result = await PostToDiscordAsync(webhookUrl, payload, ct);
        if (result.Ok && !manual)
        {
            var tz = ResolveTimeZone(cfg.DailyDigest.TimeZone);
            var today = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, tz).ToString("yyyy-MM-dd");
            lock (_configLock)
            {
                _config.DailyDigest.LastSentDate = today;
                SaveConfig(_config);
            }
        }

        return result;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cfg = GetConfig();
                if (HasAnyConfiguredChannel(cfg))
                {
                    if (cfg.Enabled)
                        await CheckAndNotifyAsync(cfg, stoppingToken);

                    await CheckAndNotifyUpdatesAsync(cfg, stoppingToken);
                }

                await CheckAndSendDailyDigestAsync(cfg, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"DiscordAlertService error: {ex.Message}");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task CheckAndNotifyUpdatesAsync(AlertConfig cfg, CancellationToken ct)
    {
        var versions = await _versionService.GetVersionInfoAsync();
        var pending = new List<(string Key, string Label, string Current, string Latest, string ReleaseUrl)>();

        if (versions.Api.UpdateAvailable && versions.Api.Latest is { } apiVersion &&
            (!_notifiedVersions.TryGetValue("api", out var notifiedApi) || notifiedApi != apiVersion))
        {
            pending.Add(("api", "Linux-Monitor API", versions.Api.Current, apiVersion, versions.Api.ReleaseUrl));
        }

        if (versions.Dashboard.UpdateAvailable && versions.Dashboard.Latest is { } dashboardVersion &&
            (!_notifiedVersions.TryGetValue("dashboard", out var notifiedDashboard) || notifiedDashboard != dashboardVersion))
        {
            pending.Add(("dashboard", "Linux-Monitor Dashboard", versions.Dashboard.Current, dashboardVersion, versions.Dashboard.ReleaseUrl));
        }

        // Vérifier également les mises à jour des modules installés
        try
        {
            var modules = await _modulesService.GetModulesAsync(false);
            if (_serviceProvider.GetService<BackupRestoreService>() is { } backup)
                modules.Add(await backup.GetSummaryAsync(false));
            if (_serviceProvider.GetService<UpdateSchedulerModuleService>() is { } sysUpd)
                modules.Add(await sysUpd.GetSummaryAsync(false));
            if (_serviceProvider.GetService<DockerMonitorService>() is { } docker)
                modules.Add(await docker.GetSummaryAsync(false));
            if (_serviceProvider.GetService<SpeedtestModuleService>() is { } speedtest)
                modules.Add(await speedtest.GetSummaryAsync(false));
            if (_serviceProvider.GetService<DiskCleanerModuleService>() is { } cleaner)
                modules.Add(await cleaner.GetSummaryAsync(false));
            if (_serviceProvider.GetService<Fail2banModuleService>() is { } fail2ban)
                modules.Add(await fail2ban.GetSummaryAsync(false));

            foreach (var mod in modules)
            {
                if (!mod.Installed || !mod.UpdateAvailable || string.IsNullOrWhiteSpace(mod.LatestVersion))
                    continue;

                var key = $"module:{mod.Id}";
                if (!_notifiedVersions.TryGetValue(key, out var notifiedVer) || notifiedVer != mod.LatestVersion)
                {
                    pending.Add((
                        key,
                        $"Module {mod.Name}",
                        mod.InstalledVersion ?? "inconnue",
                        mod.LatestVersion,
                        mod.ReleaseUrl ?? mod.RepoUrl
                    ));
                }
            }
        }
        catch { /* non-blocking */ }

        if (pending.Count == 0)
            return;

        var fields = pending.Select(item => (object)new
        {
            name = item.Label,
            value = $"Installée : **{item.Current}**\nNouvelle version : **[{item.Latest}]({item.ReleaseUrl})**",
            inline = false
        });

        var hasModulesOnly = pending.All(p => p.Key.StartsWith("module:", StringComparison.Ordinal));
        var payload = new
        {
            username = "Linux-Monitor • Mises à jour",
            embeds = new[]
            {
                new
                {
                    title = hasModulesOnly
                        ? "Mise à jour de module disponible"
                        : "Mise à jour Linux-Monitor disponible",
                    description = $"Une nouvelle version est disponible sur **{Environment.MachineName}**.",
                    color = 0x3B82F6,
                    fields,
                    footer = new { text = "Linux-Monitor • Détection automatique des versions" },
                    timestamp = DateTimeOffset.UtcNow.ToString("O")
                }
            }
        };

        var (ok, message) = await PostToDiscordAsync(cfg.DiscordWebhookUrl, payload, ct);
        if (!ok)
        {
            Console.Error.WriteLine($"Update notification failed: {message}");
            return;
        }

        foreach (var item in pending)
            _notifiedVersions[item.Key] = item.Latest;
    }

    private async Task CheckAndSendDailyDigestAsync(AlertConfig cfg, CancellationToken ct)
    {
        if (!cfg.DailyDigest.Enabled || !HasAnyConfiguredChannel(cfg))
            return;

        var tz = ResolveTimeZone(cfg.DailyDigest.TimeZone);
        var localNow = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, tz);
        var today = localNow.ToString("yyyy-MM-dd");
        if (string.Equals(cfg.DailyDigest.LastSentDate, today, StringComparison.Ordinal))
            return;

        var scheduledMinutes = cfg.DailyDigest.Hour * 60 + cfg.DailyDigest.Minute;
        var currentMinutes = localNow.Hour * 60 + localNow.Minute;

        // Envoi dans une fenêtre de 10 min à partir de l'heure locale planifiée
        if (currentMinutes >= scheduledMinutes && currentMinutes <= scheduledMinutes + 10)
        {
            var (ok, msg) = await SendDailyDigestAsync(manual: false, ct: ct);
            _auditService.Log("alerts", ok ? "info" : "warn", "daily_digest_auto", "system", "local",
                $"Rapport quotidien Discord ({cfg.DailyDigest.TimeZone}) : {msg}", ok);
        }
    }

    private async Task CheckAndNotifyAsync(AlertConfig cfg, CancellationToken ct)
    {
        var cpu = await _cpuServices.Get();
        var mem = await _memoryServices.GetAsync();
        var disk = await _diskServices.Get();
        DdosStatus? ddos = null;
        if (cfg.Thresholds.NotifyDdos)
        {
            ddos = _networkServices.GetDdosStatus(
                cfg.Thresholds.DdosRxMbps,
                cfg.Thresholds.DdosSynConnections);
        }
        var services = cfg.Thresholds.NotifyFailedServices
            ? await _servicesManager.GetServicesSnapshotAsync()
            : null;

        var triggered = new List<(string Key, string Title, string Value, string Threshold, bool Critical)>();

        if (cpu.Usage >= cfg.Thresholds.Cpu)
        {
            triggered.Add(("cpu", "Charge CPU élevée", $"{cpu.Usage:F1}%", $"{cfg.Thresholds.Cpu:F0}%", cpu.Usage >= 95));
        }

        if (mem.Usage >= cfg.Thresholds.Memory)
        {
            triggered.Add(("memory", "Mémoire RAM élevée", $"{mem.Usage:F1}% ({mem.UsedGb:F1}/{mem.TotalGb:F1} GB)", $"{cfg.Thresholds.Memory:F0}%", mem.Usage >= 95));
        }

        if (disk.Usage >= cfg.Thresholds.Disk)
        {
            // Alerte disque envoyée 1 seule fois jusqu'à ce que l'occupation redescende sous (seuil - 3%)
            if (!_diskAlertNotified)
            {
                triggered.Add(("disk", "Occupation disque élevée", $"{disk.Usage:F1}% ({disk.UsedGb:F1}/{disk.TotalGb:F1} GB)", $"{cfg.Thresholds.Disk:F0}%", disk.Usage >= 90));
            }
        }
        else if (disk.Usage < Math.Max(0, cfg.Thresholds.Disk - 3))
        {
            _diskAlertNotified = false;
        }

        if (cpu.TempCpu.HasValue && cpu.TempCpu.Value >= cfg.Thresholds.Temp)
        {
            triggered.Add(("temp", "Température CPU élevée", $"{cpu.TempCpu.Value:F1}°C", $"{cfg.Thresholds.Temp:F0}°C", cpu.TempCpu.Value >= 85));
        }

        if (ddos?.Detected == true)
        {
            triggered.Add(("ddos", "Anomalie réseau détectée",
                $"{ddos.RxMbps:F1} Mbps entrants · {ddos.SynRecvConnections} connexions SYN_RECV",
                $"{ddos.RxThresholdMbps:F0} Mbps / {ddos.SynThreshold} SYN",
                true));
        }

        if (services != null && services.Failed > 0)
        {
            var failedNames = string.Join(", ", services.List
                .Where(s => s.State == "failed")
                .Take(5)
                .Select(s => s.Name));

            triggered.Add(("services", $"{services.Failed} service(s) en échec",
                string.IsNullOrWhiteSpace(failedNames) ? $"{services.Failed} unité(s)" : failedNames, "0 échec", true));
        }

        if (triggered.Count == 0) return;

        var now = DateTimeOffset.UtcNow;
        var cooldown = TimeSpan.FromMinutes(cfg.CooldownMinutes);
        var toSend = triggered
            .Where(t => !_lastSent.TryGetValue(t.Key, out var last) || (now - last) >= cooldown)
            .ToList();

        if (toSend.Count == 0) return;

        var hasCritical = toSend.Any(a => a.Critical);
        var color = hasCritical ? 0xEF4444 : 0xF59E0B;
        var severityLabel = hasCritical ? "CRITIQUE" : "AVERTISSEMENT";

        var fields = toSend.Select(a => (object)new
        {
            name = a.Title,
            value = $"Actuel : **{a.Value}** (seuil : {a.Threshold})",
            inline = false
        }).ToList();

        fields.Add(new { name = "Serveur", value = $"`{cpu.Host}`", inline = true });
        fields.Add(new { name = "Load Avg", value = $"`{cpu.Load[0]:F2} {cpu.Load[1]:F2} {cpu.Load[2]:F2}`", inline = true });

        var payload = new
        {
            username = "Linux-Monitor",
            embeds = new[]
            {
                new
                {
                    title = $"[{severityLabel}] Alerte serveur Linux — {cpu.Host}",
                    description = $"{toSend.Count} seuil(s) dépassé(s) détecté(s) sur **{cpu.Host}** ({cpu.Os}).",
                    color,
                    fields,
                    footer = new { text = $"Linux-Monitor • Cooldown {cfg.CooldownMinutes} min" },
                    timestamp = now.ToString("O")
                }
            }
        };

        var (ok, _) = await PostToDiscordAsync(cfg.DiscordWebhookUrl, payload, ct);
        if (ok)
        {
            foreach (var item in toSend)
            {
                _lastSent[item.Key] = now;
                if (item.Key == "disk")
                    _diskAlertNotified = true;
            }
        }
    }

    public async Task<(bool Ok, string Message)> SendTestChannelAsync(TestChannelRequest req, CancellationToken ct = default)
    {
        var cfg = GetConfig();
        var ch = req.Channels ?? cfg.Channels ?? new NotificationChannelsConfig();
        var host = Environment.MachineName;
        var title = $"Test Linux-Monitor — {host}";
        var body = $"Notification de test envoyée avec succès depuis le serveur {host}.";

        return (req.Channel ?? "").Trim().ToLowerInvariant() switch
        {
            "telegram" => await SendToTelegramAsync(ch.Telegram, title, body, ct),
            "ntfy" => await SendToNtfyAsync(ch.Ntfy, title, body, priority: 3, ct),
            "gotify" => await SendToGotifyAsync(ch.Gotify, title, body, priority: 5, ct),
            "webhook" => await SendToGenericWebhookAsync(ch.GenericWebhook, title, body, 0x10B981, ct),
            _ => (false, "Canal inconnu (attendu : telegram, ntfy, gotify ou webhook).")
        };
    }

    private async Task<(bool Ok, string Message)> PostToDiscordAsync(
        string webhookUrl,
        object payload,
        CancellationToken ct = default,
        byte[]? imageBytes = null,
        string imageFileName = "chart.png")
    {
        var cfg = GetConfig();
        var json = JsonSerializer.Serialize(payload, JsonOptions);
        var (title, body, color, imageUrl) = ExtractPlainMessage(json);
        var priority = color == 0xEF4444 ? 5 : color == 0xF59E0B ? 4 : 3;

        var tasks = new List<(string Name, Task<(bool Ok, string Msg)> Task)>();

        if (IsValidDiscordWebhookUrl(webhookUrl))
            tasks.Add(("Discord", SendRawToDiscordAsync(webhookUrl, json, ct, imageBytes, imageFileName)));

        var ch = cfg.Channels ?? new NotificationChannelsConfig();
        if (ch.Telegram.Enabled)
            tasks.Add(("Telegram", SendToTelegramAsync(ch.Telegram, title, body, ct, imageUrl, imageBytes, imageFileName)));
        if (ch.Ntfy.Enabled)
            tasks.Add(("ntfy", SendToNtfyAsync(ch.Ntfy, title, body, priority, ct, imageUrl)));
        if (ch.Gotify.Enabled)
            tasks.Add(("Gotify", SendToGotifyAsync(ch.Gotify, title, body, priority + 2, ct)));
        if (ch.GenericWebhook.Enabled)
            tasks.Add(("Webhook", SendToGenericWebhookAsync(ch.GenericWebhook, title, body, color, ct, imageUrl)));

        if (tasks.Count == 0)
            return (false, "Aucun canal de notification actif.");

        await Task.WhenAll(tasks.Select(t => t.Task));

        var okNames = new List<string>();
        var errParts = new List<string>();
        foreach (var (name, task) in tasks)
        {
            var (ok, msg) = task.Result;
            if (ok) okNames.Add(name);
            else errParts.Add($"{name}: {msg}");
        }

        if (okNames.Count > 0)
        {
            var summary = $"Envoyé via {string.Join(", ", okNames)}" +
                          (errParts.Count > 0 ? $" (échecs : {string.Join(" ; ", errParts)})" : " !");
            return (true, summary);
        }

        return (false, string.Join(" | ", errParts));
    }

    private async Task<(bool Ok, string Message)> SendRawToDiscordAsync(
        string webhookUrl,
        string json,
        CancellationToken ct,
        byte[]? imageBytes = null,
        string imageFileName = "chart.png")
    {
        try
        {
            HttpResponseMessage response;
            if (imageBytes is { Length: > 0 })
            {
                using var form = new MultipartFormDataContent();
                form.Add(new StringContent(json, Encoding.UTF8, "application/json"), "payload_json");
                var fileContent = new ByteArrayContent(imageBytes);
                fileContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("image/png");
                form.Add(fileContent, "files[0]", string.IsNullOrWhiteSpace(imageFileName) ? "chart.png" : imageFileName);
                response = await _httpClient.PostAsync(webhookUrl, form, ct);
            }
            else
            {
                using var content = new StringContent(json, Encoding.UTF8, "application/json");
                response = await _httpClient.PostAsync(webhookUrl, content, ct);
            }

            using (response)
            {
                if (response.IsSuccessStatusCode)
                    return (true, "Embed Discord envoyé !");
                var respBody = await response.Content.ReadAsStringAsync(ct);
                return (false, $"HTTP {(int)response.StatusCode}: {respBody}");
            }
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private async Task<(bool Ok, string Message)> SendToTelegramAsync(
        TelegramChannelConfig tg,
        string title,
        string body,
        CancellationToken ct,
        string? imageUrl = null,
        byte[]? imageBytes = null,
        string imageFileName = "chart.png")
    {
        var token = (tg.BotToken ?? "").Trim();
        var chatId = (tg.ChatId ?? "").Trim();
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(chatId))
            return (false, "Bot Token ou Chat ID manquant.");

        try
        {
            var text = $"{title}\n\n{body}";
            if (imageBytes is { Length: > 0 })
            {
                var caption = text.Length > 1000 ? text[..1000] + "…" : text;
                using var form = new MultipartFormDataContent();
                form.Add(new StringContent(chatId), "chat_id");
                form.Add(new StringContent(caption), "caption");
                var photoContent = new ByteArrayContent(imageBytes);
                photoContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("image/png");
                form.Add(photoContent, "photo", string.IsNullOrWhiteSpace(imageFileName) ? "chart.png" : imageFileName);
                using var photoResp = await _httpClient.PostAsync($"https://api.telegram.org/bot{token}/sendPhoto", form, ct);
                if (photoResp.IsSuccessStatusCode) return (true, "Photo Telegram envoyée !");
            }
            else if (!string.IsNullOrWhiteSpace(imageUrl) && IsValidHttpUrl(imageUrl))
            {
                var caption = text.Length > 1000 ? text[..1000] + "…" : text;
                var photoPayload = JsonSerializer.Serialize(new { chat_id = chatId, photo = imageUrl, caption });
                using var photoContent = new StringContent(photoPayload, Encoding.UTF8, "application/json");
                using var photoResp = await _httpClient.PostAsync($"https://api.telegram.org/bot{token}/sendPhoto", photoContent, ct);
                if (photoResp.IsSuccessStatusCode) return (true, "Photo Telegram envoyée !");
            }

            if (text.Length > 3900) text = text[..3900] + "…";
            var payload = JsonSerializer.Serialize(new { chat_id = chatId, text, disable_web_page_preview = true });
            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var resp = await _httpClient.PostAsync($"https://api.telegram.org/bot{token}/sendMessage", content, ct);
            if (resp.IsSuccessStatusCode) return (true, "Message Telegram envoyé !");
            return (false, $"HTTP {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync(ct)}");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private async Task<(bool Ok, string Message)> SendToNtfyAsync(NtfyChannelConfig ntfy, string title, string body, int priority, CancellationToken ct, string? imageUrl = null)
    {
        var baseUrl = string.IsNullOrWhiteSpace(ntfy.ServerUrl) ? "https://ntfy.sh" : ntfy.ServerUrl.Trim().TrimEnd('/');
        var topic = (ntfy.Topic ?? "").Trim().TrimStart('/');
        if (!IsValidHttpUrl(baseUrl) || string.IsNullOrEmpty(topic))
            return (false, "Serveur ntfy ou topic invalide.");

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/{Uri.EscapeDataString(topic)}");
            req.Content = new StringContent(body, Encoding.UTF8, "text/plain");
            var safeTitle = new string(title.Where(c => c >= 32 && c <= 126).ToArray()).Trim();
            if (!string.IsNullOrEmpty(safeTitle))
                req.Headers.TryAddWithoutValidation("Title", safeTitle);
            req.Headers.TryAddWithoutValidation("Priority", Math.Clamp(priority, 1, 5).ToString());
            if (!string.IsNullOrWhiteSpace(imageUrl) && IsValidHttpUrl(imageUrl))
                req.Headers.TryAddWithoutValidation("Attach", imageUrl);
            if (!string.IsNullOrWhiteSpace(ntfy.AccessToken))
                req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {ntfy.AccessToken.Trim()}");

            using var resp = await _httpClient.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode) return (true, "Notification ntfy envoyée !");
            return (false, $"HTTP {(int)resp.StatusCode}");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private async Task<(bool Ok, string Message)> SendToGotifyAsync(GotifyChannelConfig gotify, string title, string body, int priority, CancellationToken ct)
    {
        var baseUrl = (gotify.ServerUrl ?? "").Trim().TrimEnd('/');
        var token = (gotify.AppToken ?? "").Trim();
        if (!IsValidHttpUrl(baseUrl) || string.IsNullOrEmpty(token))
            return (false, "URL Gotify ou jeton manquant.");

        try
        {
            var payload = JsonSerializer.Serialize(new { title, message = body, priority = Math.Clamp(priority, 1, 10) });
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/message");
            req.Headers.TryAddWithoutValidation("X-Gotify-Key", token);
            req.Content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var resp = await _httpClient.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode) return (true, "Notification Gotify envoyée !");
            return (false, $"HTTP {(int)resp.StatusCode}");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private async Task<(bool Ok, string Message)> SendToGenericWebhookAsync(GenericWebhookChannelConfig gw, string title, string body, int color, CancellationToken ct, string? imageUrl = null)
    {
        var url = (gw.Url ?? "").Trim();
        if (!IsValidHttpUrl(url))
            return (false, "URL de webhook générique invalide.");

        try
        {
            var severity = color == 0xEF4444 ? "critical" : color == 0xF59E0B ? "warning" : "info";
            var payload = JsonSerializer.Serialize(new
            {
                source = "linux-monitor",
                host = Environment.MachineName,
                severity,
                title,
                message = body,
                text = $"*{title}*\n{body}", // Compatible Slack / Mattermost
                imageUrl,
                timestamp = DateTimeOffset.UtcNow.ToString("O")
            });
            using var req = new HttpRequestMessage(HttpMethod.Post, url);
            req.Content = new StringContent(payload, Encoding.UTF8, "application/json");
            if (!string.IsNullOrWhiteSpace(gw.AuthHeader))
                req.Headers.TryAddWithoutValidation("Authorization", gw.AuthHeader.Trim());

            using var resp = await _httpClient.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode) return (true, "Webhook générique envoyé !");
            return (false, $"HTTP {(int)resp.StatusCode}");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static (string Title, string Body, int Color, string? ImageUrl) ExtractPlainMessage(string discordPayloadJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(discordPayloadJson);
            if (doc.RootElement.TryGetProperty("embeds", out var embeds) &&
                embeds.ValueKind == JsonValueKind.Array && embeds.GetArrayLength() > 0)
            {
                var first = embeds[0];
                var title = first.TryGetProperty("title", out var t) ? t.GetString() ?? "Linux-Monitor" : "Linux-Monitor";
                var desc = first.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "";
                var color = first.TryGetProperty("color", out var c) && c.TryGetInt32(out var ci) ? ci : 0x3B82F6;
                string? imageUrl = null;
                if (first.TryGetProperty("image", out var img) && img.ValueKind == JsonValueKind.Object &&
                    img.TryGetProperty("url", out var imgUrlProp))
                {
                    imageUrl = imgUrlProp.GetString();
                }

                var sb = new StringBuilder();
                if (!string.IsNullOrWhiteSpace(desc))
                    sb.AppendLine(StripMarkdown(desc));

                if (first.TryGetProperty("fields", out var fields) && fields.ValueKind == JsonValueKind.Array)
                {
                    foreach (var f in fields.EnumerateArray())
                    {
                        var fn = f.TryGetProperty("name", out var n) ? n.GetString() : null;
                        var fv = f.TryGetProperty("value", out var v) ? v.GetString() : null;
                        if (!string.IsNullOrWhiteSpace(fn) && !string.IsNullOrWhiteSpace(fv))
                            sb.AppendLine($"• {fn} : {StripMarkdown(fv)}");
                    }
                }

                return (title, sb.ToString().Trim(), color, imageUrl);
            }
        }
        catch { }
        return ("Linux-Monitor", "Nouvelle notification Linux-Monitor.", 0x3B82F6, null);
    }

    private static string StripMarkdown(string s) =>
        s.Replace("**", "").Replace("```", "").Replace("`", "");

    public static bool HasAnyExtraChannel(AlertConfig cfg)
    {
        var ch = cfg.Channels;
        if (ch == null) return false;
        return (ch.Telegram.Enabled && !string.IsNullOrWhiteSpace(ch.Telegram.BotToken) && !string.IsNullOrWhiteSpace(ch.Telegram.ChatId))
            || (ch.Ntfy.Enabled && !string.IsNullOrWhiteSpace(ch.Ntfy.Topic))
            || (ch.Gotify.Enabled && IsValidHttpUrl(ch.Gotify.ServerUrl) && !string.IsNullOrWhiteSpace(ch.Gotify.AppToken))
            || (ch.GenericWebhook.Enabled && IsValidHttpUrl(ch.GenericWebhook.Url));
    }

    public static bool HasAnyConfiguredChannel(AlertConfig cfg) =>
        IsValidDiscordWebhookUrl(cfg.DiscordWebhookUrl) || HasAnyExtraChannel(cfg);

    public static bool IsValidHttpUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        return Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
               (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);
    }

    public static bool IsValidDiscordWebhookUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps) return false;

        var host = uri.Host.ToLowerInvariant();
        var validHost = host is "discord.com" or "discordapp.com" or "canary.discord.com" or "ptb.discord.com";
        return validHost && uri.AbsolutePath.StartsWith("/api/webhooks/", StringComparison.OrdinalIgnoreCase);
    }

    public static bool TryValidateSafeRegex(string pattern, out string error)
    {
        error = "";
        // Protection anti-ReDoS contre les quantificateurs imbriqués catastrophiques (ex: (a+)+, (.*)+)
        if (Regex.IsMatch(pattern, @"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]"))
        {
            error = "quantificateur imbriqué dangereux (protection anti-ReDoS)";
            return false;
        }

        try
        {
            var rx = new Regex(pattern, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
            _ = rx.IsMatch("sudo ls -la /tmp");
            _ = rx.IsMatch(new string('a', 32) + "!");
            return true;
        }
        catch (RegexMatchTimeoutException)
        {
            error = "expression trop lente / risque ReDoS (timeout 100ms dépassé)";
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool IsValidTimeZone(string? tzId)
    {
        if (string.IsNullOrWhiteSpace(tzId)) return false;
        if (tzId.Equals("UTC", StringComparison.OrdinalIgnoreCase)) return true;
        return TimeZoneInfo.TryFindSystemTimeZoneById(tzId, out _);
    }

    public static TimeZoneInfo ResolveTimeZone(string? tzId)
    {
        if (!string.IsNullOrWhiteSpace(tzId) && TimeZoneInfo.TryFindSystemTimeZoneById(tzId, out var tz))
            return tz;
        return TimeZoneInfo.Utc;
    }

    private static AlertConfig CloneConfig(AlertConfig src)
    {
        return new AlertConfig
        {
            Enabled = src.Enabled,
            DiscordWebhookUrl = src.DiscordWebhookUrl,
            CooldownMinutes = src.CooldownMinutes,
            Thresholds = new AlertThresholds
            {
                Cpu = src.Thresholds.Cpu,
                Memory = src.Thresholds.Memory,
                Disk = src.Thresholds.Disk,
                Temp = src.Thresholds.Temp,
                DdosRxMbps = src.Thresholds.DdosRxMbps,
                DdosSynConnections = src.Thresholds.DdosSynConnections,
                NotifyDdos = src.Thresholds.NotifyDdos,
                NotifyFailedServices = src.Thresholds.NotifyFailedServices
            },
            SensitiveCommands = new SensitiveCommandsConfig
            {
                Enabled = src.SensitiveCommands.Enabled,
                MonitorAllAccounts = src.SensitiveCommands.MonitorAllAccounts,
                Accounts = [.. src.SensitiveCommands.Accounts],
                Rules = src.SensitiveCommands.Rules.Select(r => new SensitiveCommandRule
                {
                    Id = r.Id,
                    Name = r.Name,
                    Category = r.Category,
                    Pattern = r.Pattern,
                    Severity = r.Severity,
                    Enabled = r.Enabled,
                    IsRegex = r.IsRegex
                }).ToList()
            },
            DailyDigest = new DailyDigestConfig
            {
                Enabled = src.DailyDigest.Enabled,
                TimeZone = string.IsNullOrWhiteSpace(src.DailyDigest.TimeZone) ? "Europe/Paris" : src.DailyDigest.TimeZone,
                Hour = src.DailyDigest.Hour,
                Minute = src.DailyDigest.Minute,
                LastSentDate = src.DailyDigest.LastSentDate
            },
            Channels = new NotificationChannelsConfig
            {
                Telegram = new TelegramChannelConfig
                {
                    Enabled = src.Channels?.Telegram?.Enabled ?? false,
                    BotToken = src.Channels?.Telegram?.BotToken ?? "",
                    ChatId = src.Channels?.Telegram?.ChatId ?? ""
                },
                Ntfy = new NtfyChannelConfig
                {
                    Enabled = src.Channels?.Ntfy?.Enabled ?? false,
                    ServerUrl = string.IsNullOrWhiteSpace(src.Channels?.Ntfy?.ServerUrl) ? "https://ntfy.sh" : src.Channels.Ntfy.ServerUrl,
                    Topic = src.Channels?.Ntfy?.Topic ?? "",
                    AccessToken = src.Channels?.Ntfy?.AccessToken ?? ""
                },
                Gotify = new GotifyChannelConfig
                {
                    Enabled = src.Channels?.Gotify?.Enabled ?? false,
                    ServerUrl = src.Channels?.Gotify?.ServerUrl ?? "",
                    AppToken = src.Channels?.Gotify?.AppToken ?? ""
                },
                GenericWebhook = new GenericWebhookChannelConfig
                {
                    Enabled = src.Channels?.GenericWebhook?.Enabled ?? false,
                    Url = src.Channels?.GenericWebhook?.Url ?? "",
                    AuthHeader = src.Channels?.GenericWebhook?.AuthHeader ?? ""
                }
            }
        };
    }

    private AlertConfig LoadConfig()
    {
        try
        {
            if (File.Exists(_configPath))
            {
                var raw = File.ReadAllText(_configPath);
                var parsed = JsonSerializer.Deserialize<AlertConfig>(raw, JsonOptions);
                if (parsed != null)
                {
                    parsed.Thresholds ??= new AlertThresholds();
                    parsed.SensitiveCommands ??= new SensitiveCommandsConfig();
                    if (parsed.SensitiveCommands.Rules == null || parsed.SensitiveCommands.Rules.Count == 0)
                        parsed.SensitiveCommands.Rules = SensitiveCommandsConfig.CreateDefaultRules();
                    else
                    {
                        // Auto-migration de l'ancien motif par défaut chmod-777 si déjà persisté
                        foreach (var rule in parsed.SensitiveCommands.Rules)
                        {
                            if (rule.Id == "chmod-777" &&
                                rule.Pattern == @"\bchmod\s+(-[a-zA-Z]+\s+)*(0?777|a\+rwx)\b")
                            {
                                rule.Pattern = @"\bchmod\s+(?:-[a-zA-Z]{1,6}\s+){0,3}(0?777|a\+rwx)\b";
                            }
                        }
                    }
                    parsed.SensitiveCommands.Accounts ??= [];
                    parsed.DailyDigest ??= new DailyDigestConfig();
                    parsed.Channels ??= new NotificationChannelsConfig();
                    parsed.Channels.Telegram ??= new TelegramChannelConfig();
                    parsed.Channels.Ntfy ??= new NtfyChannelConfig();
                    parsed.Channels.Gotify ??= new GotifyChannelConfig();
                    parsed.Channels.GenericWebhook ??= new GenericWebhookChannelConfig();
                    return parsed;
                }
            }
        }
        catch { }

        return new AlertConfig();
    }

    private void SaveConfig(AlertConfig config)
    {
        try
        {
            var json = JsonSerializer.Serialize(config, JsonOptions);
            File.WriteAllText(_configPath, json);
            AuthService.TrySetRestrictiveFilePermissions(_configPath);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to save alert config: {ex.Message}");
        }
    }
}
