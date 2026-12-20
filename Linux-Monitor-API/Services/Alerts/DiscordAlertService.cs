using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using Linux_Monitor_API.Models.Alerts;
using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Services;

namespace Linux_Monitor_API.Services.Alerts;

public class DiscordAlertService : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly object _configLock = new();
    private readonly string _configPath;
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromSeconds(10) };
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastSent = new();

    private readonly CpuServices _cpuServices;
    private readonly MemoryServices _memoryServices;
    private readonly DiskServices _diskServices;
    private readonly ServicesManager _servicesManager;

    private AlertConfig _config;

    public DiscordAlertService(
        CpuServices cpuServices,
        MemoryServices memoryServices,
        DiskServices diskServices,
        ServicesManager servicesManager)
    {
        _cpuServices = cpuServices;
        _memoryServices = memoryServices;
        _diskServices = diskServices;
        _servicesManager = servicesManager;

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        _configPath = Path.Combine(dataDir, "alerts.json");
        _config = LoadConfig();
    }

    public AlertConfig GetConfig()
    {
        lock (_configLock)
        {
            return new AlertConfig
            {
                Enabled = _config.Enabled,
                DiscordWebhookUrl = _config.DiscordWebhookUrl,
                CooldownMinutes = _config.CooldownMinutes,
                Thresholds = new AlertThresholds
                {
                    Cpu = _config.Thresholds.Cpu,
                    Memory = _config.Thresholds.Memory,
                    Disk = _config.Thresholds.Disk,
                    Temp = _config.Thresholds.Temp,
                    NotifyFailedServices = _config.Thresholds.NotifyFailedServices
                }
            };
        }
    }

    public (bool Ok, string Message, AlertConfig Config) UpdateConfig(AlertConfig incoming)
    {
        var url = (incoming.DiscordWebhookUrl ?? "").Trim();
        if (!string.IsNullOrEmpty(url) && !IsValidDiscordWebhookUrl(url))
        {
            return (false, "URL de webhook Discord invalide (attendu: https://discord.com/api/webhooks/...).", GetConfig());
        }

        var sanitized = new AlertConfig
        {
            Enabled = incoming.Enabled,
            DiscordWebhookUrl = url,
            CooldownMinutes = Math.Clamp(incoming.CooldownMinutes, 1, 1440),
            Thresholds = new AlertThresholds
            {
                Cpu = Math.Clamp(incoming.Thresholds?.Cpu ?? 85, 10, 100),
                Memory = Math.Clamp(incoming.Thresholds?.Memory ?? 90, 10, 100),
                Disk = Math.Clamp(incoming.Thresholds?.Disk ?? 80, 10, 100),
                Temp = Math.Clamp(incoming.Thresholds?.Temp ?? 75, 30, 120),
                NotifyFailedServices = incoming.Thresholds?.NotifyFailedServices ?? true
            }
        };

        lock (_configLock)
        {
            _config = sanitized;
            SaveConfig(_config);
        }

        return (true, "Configuration des alertes enregistrée.", GetConfig());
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
                    color = 0x10B981, // Emerald green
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

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Initial grace period before monitoring alerts
        try { await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cfg = GetConfig();
                if (cfg.Enabled && IsValidDiscordWebhookUrl(cfg.DiscordWebhookUrl))
                {
                    await CheckAndNotifyAsync(cfg, stoppingToken);
                }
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

    private async Task CheckAndNotifyAsync(AlertConfig cfg, CancellationToken ct)
    {
        var cpu = await _cpuServices.Get();
        var mem = await _memoryServices.GetAsync();
        var disk = await _diskServices.Get();
        var services = cfg.Thresholds.NotifyFailedServices
            ? await _servicesManager.GetServicesSnapshotAsync()
            : null;

        var triggered = new List<(string Key, string Title, string Value, string Threshold, bool Critical)>();

        if (cpu.Usage >= cfg.Thresholds.Cpu)
        {
            triggered.Add((
                "cpu",
                "Charge CPU élevée",
                $"{cpu.Usage:F1}%",
                $"{cfg.Thresholds.Cpu:F0}%",
                cpu.Usage >= 95));
        }

        if (mem.Usage >= cfg.Thresholds.Memory)
        {
            triggered.Add((
                "memory",
                "Mémoire RAM élevée",
                $"{mem.Usage:F1}% ({mem.UsedGb:F1}/{mem.TotalGb:F1} GB)",
                $"{cfg.Thresholds.Memory:F0}%",
                mem.Usage >= 95));
        }

        if (disk.Usage >= cfg.Thresholds.Disk)
        {
            triggered.Add((
                "disk",
                "Occupation disque élevée",
                $"{disk.Usage:F1}% ({disk.UsedGb:F1}/{disk.TotalGb:F1} GB)",
                $"{cfg.Thresholds.Disk:F0}%",
                disk.Usage >= 90));
        }

        if (cpu.TempCpu.HasValue && cpu.TempCpu.Value >= cfg.Thresholds.Temp)
        {
            triggered.Add((
                "temp",
                "Température CPU élevée",
                $"{cpu.TempCpu.Value:F1}°C",
                $"{cfg.Thresholds.Temp:F0}°C",
                cpu.TempCpu.Value >= 85));
        }

        if (services != null && services.Failed > 0)
        {
            var failedNames = string.Join(", ", services.List
                .Where(s => s.State == "failed")
                .Take(5)
                .Select(s => s.Name));

            triggered.Add((
                "services",
                $"{services.Failed} service(s) en échec",
                string.IsNullOrWhiteSpace(failedNames) ? $"{services.Failed} unité(s)" : failedNames,
                "0 échec",
                true));
        }

        if (triggered.Count == 0) return;

        var now = DateTimeOffset.UtcNow;
        var cooldown = TimeSpan.FromMinutes(cfg.CooldownMinutes);
        var toSend = triggered
            .Where(t => !_lastSent.TryGetValue(t.Key, out var last) || (now - last) >= cooldown)
            .ToList();

        if (toSend.Count == 0) return;

        var hasCritical = toSend.Any(a => a.Critical);
        var color = hasCritical ? 0xEF4444 : 0xF59E0B; // Red or Amber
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
                _lastSent[item.Key] = now;
        }
    }

    private async Task<(bool Ok, string Message)> PostToDiscordAsync(
        string webhookUrl,
        object payload,
        CancellationToken ct = default)
    {
        try
        {
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = await _httpClient.PostAsync(webhookUrl, content, ct);

            if (response.IsSuccessStatusCode)
                return (true, "Embed Discord envoyé avec succès !");

            var body = await response.Content.ReadAsStringAsync(ct);
            return (false, $"Discord a renvoyé HTTP {(int)response.StatusCode}: {body}");
        }
        catch (Exception ex)
        {
            return (false, $"Erreur d'envoi vers Discord : {ex.Message}");
        }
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
            if (OperatingSystem.IsLinux())
                File.SetUnixFileMode(_configPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to save alert config: {ex.Message}");
        }
    }
}
