using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Alerts;

namespace Linux_Monitor_API.Services.Modules;

public class SpeedtestSample
{
    public string Timestamp { get; set; } = "";
    public double DownloadMbps { get; set; }
    public double UploadMbps { get; set; }
    public double PingMs { get; set; }
    public double JitterMs { get; set; }
    public string Server { get; set; } = "Cloudflare Edge";
    public string Trigger { get; set; } = "manual"; // manual | scheduled
}

public class SpeedtestConfig
{
    public bool ScheduleEnabled { get; set; }
    /// <summary>Intervalle en heures : 6, 12 ou 24.</summary>
    public int IntervalHours { get; set; } = 24;
    public bool NotifyDiscord { get; set; }
    public bool NotifyOnlyIfSlow { get; set; }
    public double MinDownloadMbps { get; set; } = 50;
    public string DiscordWebhookUrl { get; set; } = "";
    public string? LastRunAt { get; set; }
}

public class SpeedtestDetails
{
    public ModuleSummary Summary { get; set; } = new();
    public SpeedtestConfig Config { get; set; } = new();
    public bool TestRunning { get; set; }
    public string? LastError { get; set; }
    public SpeedtestSample? Latest { get; set; }
    public double AvgDownloadMbps { get; set; }
    public double AvgUploadMbps { get; set; }
    public double AvgPingMs { get; set; }
    public List<SpeedtestSample> History { get; set; } = [];
}

public class SpeedtestModuleService : BackgroundService
{
    public const string ModuleId = "speedtest";
    private const string RepoSlug = "Tools-Linux/Linux-Monitor-Speedtest";
    private const string RepoUrl = "https://github.com/Tools-Linux/Linux-Monitor-Speedtest";
    private const string InstallDir = "/opt/linux-monitor-speedtest";
    private const string VersionPath = "/opt/linux-monitor-speedtest/version.txt";
    private const int MaxHistory = 180;

    private static readonly Regex SemverRegex = new(@"(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly DiscordAlertService _discord;
    private readonly HttpClient _githubHttp;
    private readonly HttpClient _speedHttp;
    private readonly string _markerPath;
    private readonly string _configPath;
    private readonly string _historyPath;
    private readonly object _lock = new();

    private SpeedtestConfig _config = new();
    private List<SpeedtestSample> _history = [];
    private bool _busy;
    private string? _busyAction;
    private string _lastTaskState = "idle";
    private string _lastTaskMessage = "";
    private bool _testRunning;
    private string? _lastError;
    private (string? Tag, string Url, DateTimeOffset CheckedAt)? _latestCache;

    public SpeedtestModuleService(DiscordAlertService discord)
    {
        _discord = discord;
        _githubHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _githubHttp.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        _githubHttp.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        _speedHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(45) };
        _speedHttp.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-Speedtest/1.0");

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _markerPath = Path.Combine(dataDir, "module-speedtest.installed");
        _configPath = Path.Combine(dataDir, "speedtest-config.json");
        _historyPath = Path.Combine(dataDir, "speedtest-history.json");
        LoadState();
    }

    public bool IsInstalled => File.Exists(VersionPath) || File.Exists(_markerPath);

    public async Task<ModuleSummary> GetSummaryAsync(bool forceRefresh = false)
    {
        var installed = IsInstalled;
        var installedVersion = installed ? ReadInstalledVersion() : null;
        var latest = await FetchLatestReleaseAsync(forceRefresh);
        var updateAvailable = installed &&
                              !string.IsNullOrWhiteSpace(latest.Tag) &&
                              !string.IsNullOrWhiteSpace(installedVersion) &&
                              IsNewerVersion(latest.Tag, installedVersion);

        bool busy, scheduled;
        string? busyAction;
        string lastState, lastMsg;
        lock (_lock)
        {
            busy = _busy;
            busyAction = _busyAction;
            lastState = _lastTaskState;
            lastMsg = _lastTaskMessage;
            scheduled = _config.ScheduleEnabled;
        }

        return new ModuleSummary
        {
            Id = ModuleId,
            Name = "Linux-Monitor Speedtest",
            Description = "Mesurez la bande passante (Download, Upload, Ping, Jitter) à la demande ou de façon planifiée avec historique graphique.",
            Category = "Réseau",
            Repo = RepoSlug,
            RepoUrl = RepoUrl,
            Installed = installed,
            Running = installed && scheduled,
            ServiceStatus = !installed ? "not-installed" : scheduled ? "active" : "inactive",
            InstalledVersion = installedVersion,
            LatestVersion = latest.Tag,
            UpdateAvailable = updateAvailable,
            ReleaseUrl = latest.Url,
            Busy = busy,
            BusyAction = busyAction,
            LastTaskState = lastState,
            LastTaskMessage = lastMsg
        };
    }

    public async Task<SpeedtestDetails> GetDetailsAsync(bool forceRefresh = false)
    {
        var summary = await GetSummaryAsync(forceRefresh);
        lock (_lock)
        {
            var hist = _history.ToList();
            return new SpeedtestDetails
            {
                Summary = summary,
                Config = new SpeedtestConfig
                {
                    ScheduleEnabled = _config.ScheduleEnabled,
                    IntervalHours = _config.IntervalHours,
                    NotifyDiscord = _config.NotifyDiscord,
                    NotifyOnlyIfSlow = _config.NotifyOnlyIfSlow,
                    MinDownloadMbps = _config.MinDownloadMbps,
                    DiscordWebhookUrl = _config.DiscordWebhookUrl,
                    LastRunAt = _config.LastRunAt
                },
                TestRunning = _testRunning,
                LastError = _lastError,
                Latest = hist.LastOrDefault(),
                AvgDownloadMbps = hist.Count > 0 ? Math.Round(hist.Average(h => h.DownloadMbps), 1) : 0,
                AvgUploadMbps = hist.Count > 0 ? Math.Round(hist.Average(h => h.UploadMbps), 1) : 0,
                AvgPingMs = hist.Count > 0 ? Math.Round(hist.Average(h => h.PingMs), 1) : 0,
                History = hist
            };
        }
    }

    public (bool Ok, string Message) TriggerInstallOrUpdate(bool update)
    {
        lock (_lock)
        {
            if (_busy) return (false, "Une opération est déjà en cours sur Speedtest.");
            _busy = true;
            _busyAction = update ? "update" : "install";
            _lastTaskState = "running";
            _lastTaskMessage = update ? "Mise à jour de Speedtest…" : "Installation de Speedtest…";
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var latest = await FetchLatestReleaseAsync(forceRefresh: true);
                var ver = latest.Tag ?? "v1.0.0";
                File.WriteAllText(_markerPath, ver);
                lock (_lock)
                {
                    _lastTaskState = "succeeded";
                    _lastTaskMessage = $"Linux-Monitor Speedtest {ver} installé.";
                }
            }
            catch (Exception ex)
            {
                lock (_lock)
                {
                    _lastTaskState = "failed";
                    _lastTaskMessage = $"Erreur : {ex.Message}";
                }
            }
            finally
            {
                lock (_lock) { _busy = false; _busyAction = null; }
            }
        });

        return (true, update ? "Mise à jour de Speedtest lancée." : "Installation de Speedtest lancée.");
    }

    public (bool Ok, string Message) TriggerUninstall()
    {
        lock (_lock)
        {
            if (_busy) return (false, "Une opération est déjà en cours sur Speedtest.");
            _busy = true;
            _busyAction = "uninstall";
        }

        try
        {
            if (File.Exists(_markerPath)) File.Delete(_markerPath);
            if (Directory.Exists(InstallDir)) Directory.Delete(InstallDir, true);
            lock (_lock)
            {
                _config.ScheduleEnabled = false;
                SaveConfigLocked();
                _lastTaskState = "succeeded";
                _lastTaskMessage = "Module Speedtest désinstallé.";
            }
            return (true, "Module Linux-Monitor Speedtest désinstallé.");
        }
        catch (Exception ex)
        {
            return (false, $"Erreur : {ex.Message}");
        }
        finally
        {
            lock (_lock) { _busy = false; _busyAction = null; }
        }
    }

    public (bool Ok, string Message, SpeedtestConfig Config) UpdateConfig(SpeedtestConfig req)
    {
        var validInterval = req.IntervalHours is 6 or 12 or 24 ? req.IntervalHours : 24;
        var webhook = (req.DiscordWebhookUrl ?? "").Trim();
        if (!string.IsNullOrEmpty(webhook) && !DiscordAlertService.IsValidDiscordWebhookUrl(webhook))
            return (false, "URL de webhook Discord invalide.", _config);

        var minDl = Math.Clamp(req.MinDownloadMbps, 1, 100_000);
        lock (_lock)
        {
            _config.ScheduleEnabled = req.ScheduleEnabled;
            _config.IntervalHours = validInterval;
            _config.NotifyDiscord = req.NotifyDiscord;
            _config.NotifyOnlyIfSlow = req.NotifyOnlyIfSlow;
            _config.MinDownloadMbps = minDl;
            _config.DiscordWebhookUrl = webhook;
            SaveConfigLocked();
            return (true,
                "Configuration Speedtest enregistrée.",
                new SpeedtestConfig
                {
                    ScheduleEnabled = _config.ScheduleEnabled,
                    IntervalHours = _config.IntervalHours,
                    NotifyDiscord = _config.NotifyDiscord,
                    NotifyOnlyIfSlow = _config.NotifyOnlyIfSlow,
                    MinDownloadMbps = _config.MinDownloadMbps,
                    DiscordWebhookUrl = _config.DiscordWebhookUrl,
                    LastRunAt = _config.LastRunAt
                });
        }
    }

    public (bool Ok, string Message) TriggerRun(string trigger = "manual")
    {
        if (!IsInstalled) return (false, "Le module Speedtest n'est pas installé.");
        lock (_lock)
        {
            if (_testRunning) return (false, "Un test de débit est déjà en cours.");
            _testRunning = true;
            _lastError = null;
        }

        _ = Task.Run(async () => await ExecuteSpeedtestAsync(trigger));
        return (true, "Test de débit démarré (10–15 secondes)…");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(15));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (IsInstalled)
                {
                    bool shouldRun = false;
                    lock (_lock)
                    {
                        if (_config.ScheduleEnabled && !_testRunning)
                        {
                            if (string.IsNullOrWhiteSpace(_config.LastRunAt) ||
                                !DateTimeOffset.TryParse(_config.LastRunAt, out var last) ||
                                DateTimeOffset.UtcNow - last >= TimeSpan.FromHours(_config.IntervalHours))
                            {
                                shouldRun = true;
                                _testRunning = true;
                                _lastError = null;
                            }
                        }
                    }

                    if (shouldRun)
                        await ExecuteSpeedtestAsync("scheduled", stoppingToken);
                }
            }
            catch (OperationCanceledException) { break; }
            catch { /* non-blocking */ }

            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken)) break;
            }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task ExecuteSpeedtestAsync(string trigger, CancellationToken ct = default)
    {
        try
        {
            // 1) Ping & Jitter (8 requêtes vers Cloudflare Edge ; la 1re sert de warmup TLS/TCP)
            var pings = new List<double>();
            for (var i = 0; i < 8; i++)
            {
                var sw = Stopwatch.StartNew();
                using var resp = await _speedHttp.GetAsync("https://speed.cloudflare.com/__down?bytes=0", ct);
                sw.Stop();
                if (resp.IsSuccessStatusCode && i > 0)
                    pings.Add(sw.Elapsed.TotalMilliseconds);
            }

            if (pings.Count == 0)
                throw new Exception("Serveur de test Cloudflare injoignable.");

            var avgPing = pings.Average();
            double jitter = 0;
            if (pings.Count > 1)
            {
                var diffs = new List<double>();
                for (var i = 1; i < pings.Count; i++)
                    diffs.Add(Math.Abs(pings[i] - pings[i - 1]));
                jitter = diffs.Average();
            }

            // 2) Download multi-flux adaptatif (4 flux parallèles, jusqu'à 200 Mo, fenêtre 6,5 s dont 1 s de warmup TCP)
            var dlMbps = await MeasureDownloadMbpsAsync(ct);

            // 3) Upload multi-flux (3 flux parallèles de 12 Mo = 36 Mo max, fenêtre 6 s)
            var ulMbps = await MeasureUploadMbpsAsync(ct);

            {
                var sample = new SpeedtestSample
                {
                    Timestamp = DateTime.UtcNow.ToString("O"),
                    DownloadMbps = Math.Round(dlMbps, 1),
                    UploadMbps = Math.Round(ulMbps, 1),
                    PingMs = Math.Round(avgPing, 1),
                    JitterMs = Math.Round(jitter, 1),
                    Server = "Cloudflare Edge (multi-flux)",
                    Trigger = trigger
                };

                bool notify, onlySlow;
                double minDl;
                string webhook;
                List<SpeedtestSample> chartSamples;
                lock (_lock)
                {
                    _history.Add(sample);
                    if (_history.Count > MaxHistory)
                        _history = _history.TakeLast(MaxHistory).ToList();
                    _config.LastRunAt = sample.Timestamp;
                    notify = _config.NotifyDiscord;
                    onlySlow = _config.NotifyOnlyIfSlow;
                    minDl = _config.MinDownloadMbps;
                    webhook = _config.DiscordWebhookUrl;
                    chartSamples = _history.TakeLast(15).ToList();
                    SaveHistoryLocked();
                    SaveConfigLocked();
                }

                var isSlow = sample.DownloadMbps < minDl;
                if (notify && (!onlySlow || isSlow))
                {
                    var chartPng = await RenderSpeedtestChartPngAsync(chartSamples, ct);
                    await _discord.SendModuleEmbedAsync(
                        "Speedtest",
                        isSlow
                            ? $"⚠️ Débit Internet faible détecté — {sample.DownloadMbps:F1} Mbps"
                            : $"📊 Résultat Speedtest — {sample.DownloadMbps:F1} Mbps ↓ / {sample.UploadMbps:F1} Mbps ↑",
                        isSlow
                            ? $"Le débit descendant sur **{Environment.MachineName}** est passé sous le seuil de `{minDl:F0} Mbps`."
                            : $"Test de débit ({(trigger == "scheduled" ? "planifié" : "manuel")}) terminé sur **{Environment.MachineName}**.",
                        isSlow ? 0xEF4444 : 0x10B981,
                        [
                            new { name = "Download", value = $"**{sample.DownloadMbps:F1} Mbps**", inline = true },
                            new { name = "Upload", value = $"**{sample.UploadMbps:F1} Mbps**", inline = true },
                            new { name = "Ping / Jitter", value = $"`{sample.PingMs:F1} ms` / `{sample.JitterMs:F1} ms`", inline = true }
                        ],
                        webhook,
                        ct,
                        imageBytes: chartPng,
                        imageFileName: "speedtest-chart.png");
                }
            }
        }
        catch (Exception ex)
        {
            bool notify;
            string webhook;
            lock (_lock)
            {
                _lastError = ex.Message.Length > 180 ? ex.Message[..180] : ex.Message;
                notify = _config.NotifyDiscord;
                webhook = _config.DiscordWebhookUrl;
            }
            if (notify)
            {
                await _discord.SendModuleEmbedAsync(
                    "Speedtest",
                    "🔴 Échec du Speedtest",
                    $"Le test de débit a échoué sur **{Environment.MachineName}**.",
                    0xEF4444,
                    [new { name = "Erreur", value = $"`{_lastError}`", inline = false }],
                    webhook,
                    ct);
            }
        }
        finally
        {
            lock (_lock) { _testRunning = false; }
        }
    }

    private async Task<double> MeasureDownloadMbpsAsync(CancellationToken ct)
    {
        const int streams = 4;
        const int bytesPerStream = 50_000_000; // 4 x 50 Mo = 200 Mo max
        const double warmupSec = 1.0;
        const double maxWindowSec = 6.5;

        using var windowCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        windowCts.CancelAfter(TimeSpan.FromSeconds(maxWindowSec));

        var sw = Stopwatch.StartNew();
        long measuredBytes = 0;
        long totalBytes = 0;
        double measureStartSec = warmupSec;

        var tasks = Enumerable.Range(0, streams).Select(async _ =>
        {
            var buf = new byte[65536];
            try
            {
                using var resp = await _speedHttp.GetAsync(
                    $"https://speed.cloudflare.com/__down?bytes={bytesPerStream}",
                    HttpCompletionOption.ResponseHeadersRead,
                    windowCts.Token);
                if (!resp.IsSuccessStatusCode) return;
                await using var stream = await resp.Content.ReadAsStreamAsync(windowCts.Token);
                int n;
                while ((n = await stream.ReadAsync(buf, windowCts.Token)) > 0)
                {
                    Interlocked.Add(ref totalBytes, n);
                    if (sw.Elapsed.TotalSeconds >= warmupSec)
                        Interlocked.Add(ref measuredBytes, n);
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // Fin normale de la fenêtre de mesure
            }
        });

        await Task.WhenAll(tasks);
        sw.Stop();

        var elapsed = sw.Elapsed.TotalSeconds;
        if (measuredBytes > 0 && elapsed > measureStartSec + 0.3)
        {
            var activeSec = elapsed - measureStartSec;
            return (measuredBytes * 8.0) / (activeSec * 1_000_000.0);
        }

        if (totalBytes == 0 || elapsed <= 0)
            throw new Exception("Échec du téléchargement de test.");
        return (totalBytes * 8.0) / (elapsed * 1_000_000.0);
    }

    private async Task<double> MeasureUploadMbpsAsync(CancellationToken ct)
    {
        const int streams = 3;
        const int chunkBytes = 12_000_000; // 3 x 12 Mo = 36 Mo
        const double maxWindowSec = 8.0;

        var payload = new byte[chunkBytes];
        using var windowCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        windowCts.CancelAfter(TimeSpan.FromSeconds(maxWindowSec));

        var sw = Stopwatch.StartNew();
        long uploadedBytes = 0;

        var tasks = Enumerable.Range(0, streams).Select(async _ =>
        {
            try
            {
                using var content = new ByteArrayContent(payload);
                content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using var resp = await _speedHttp.PostAsync("https://speed.cloudflare.com/__up", content, windowCts.Token);
                if (resp.IsSuccessStatusCode)
                    Interlocked.Add(ref uploadedBytes, chunkBytes);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // Fin normale de la fenêtre sur ligne lente
            }
        });

        await Task.WhenAll(tasks);
        sw.Stop();

        // Repli sur un seul envoi de 4 Mo si la ligne est très lente et n'a terminé aucun flux de 12 Mo dans la fenêtre
        if (uploadedBytes == 0)
        {
            const int fallbackBytes = 4_000_000;
            var fbPayload = new byte[fallbackBytes];
            var fbSw = Stopwatch.StartNew();
            using var content = new ByteArrayContent(fbPayload);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using var resp = await _speedHttp.PostAsync("https://speed.cloudflare.com/__up", content, ct);
            resp.EnsureSuccessStatusCode();
            fbSw.Stop();
            return fbSw.Elapsed.TotalSeconds > 0
                ? (fallbackBytes * 8.0) / (fbSw.Elapsed.TotalSeconds * 1_000_000.0)
                : 0;
        }

        return sw.Elapsed.TotalSeconds > 0
            ? (uploadedBytes * 8.0) / (sw.Elapsed.TotalSeconds * 1_000_000.0)
            : 0;
    }

    private async Task<byte[]?> RenderSpeedtestChartPngAsync(List<SpeedtestSample> samples, CancellationToken ct)
    {
        if (samples.Count == 0) return null;

        object chartConfig;
        if (samples.Count == 1)
        {
            var s = samples[0];
            chartConfig = new
            {
                type = "bar",
                data = new
                {
                    labels = new[] { "Download (Mbps)", "Upload (Mbps)" },
                    datasets = new object[]
                    {
                        new
                        {
                            label = Environment.MachineName,
                            data = new[] { Math.Round(s.DownloadMbps, 1), Math.Round(s.UploadMbps, 1) },
                            backgroundColor = new[] { "rgba(16,185,129,0.75)", "rgba(59,130,246,0.75)" },
                            borderColor = new[] { "#10B981", "#3B82F6" },
                            borderWidth = 2,
                            borderRadius = 6
                        }
                    }
                },
                options = new
                {
                    plugins = new
                    {
                        legend = new { display = false },
                        title = new
                        {
                            display = true,
                            text = $"Speedtest — {Environment.MachineName} ({s.PingMs:F1} ms)",
                            color = "#F3F4F6",
                            font = new { size = 14 }
                        }
                    },
                    scales = new
                    {
                        x = new { ticks = new { color = "#E5E7EB" }, grid = new { color = "rgba(255,255,255,0.06)" } },
                        y = new { beginAtZero = true, ticks = new { color = "#9CA3AF" }, grid = new { color = "rgba(255,255,255,0.08)" } }
                    }
                }
            };
        }
        else
        {
            var labels = samples.Select(s =>
                DateTimeOffset.TryParse(s.Timestamp, out var dt)
                    ? dt.ToLocalTime().ToString("dd/MM HH:mm")
                    : "").ToArray();

            var dlData = samples.Select(s => Math.Round(s.DownloadMbps, 1)).ToArray();
            var ulData = samples.Select(s => Math.Round(s.UploadMbps, 1)).ToArray();

            chartConfig = new
            {
                type = "line",
                data = new
                {
                    labels,
                    datasets = new object[]
                    {
                        new
                        {
                            label = "Download (Mbps)",
                            data = dlData,
                            borderColor = "#10B981",
                            backgroundColor = "rgba(16,185,129,0.18)",
                            fill = true,
                            tension = 0.35,
                            pointRadius = 3,
                            borderWidth = 2.5
                        },
                        new
                        {
                            label = "Upload (Mbps)",
                            data = ulData,
                            borderColor = "#3B82F6",
                            backgroundColor = "rgba(59,130,246,0.14)",
                            fill = true,
                            tension = 0.35,
                            pointRadius = 3,
                            borderWidth = 2.5
                        }
                    }
                },
                options = new
                {
                    plugins = new
                    {
                        legend = new { labels = new { color = "#E5E7EB", font = new { size = 12 } } },
                        title = new
                        {
                            display = true,
                            text = $"Historique Speedtest — {Environment.MachineName}",
                            color = "#F3F4F6",
                            font = new { size = 14 }
                        }
                    },
                    scales = new
                    {
                        x = new
                        {
                            ticks = new { color = "#9CA3AF", maxRotation = 0 },
                            grid = new { color = "rgba(255,255,255,0.06)" }
                        },
                        y = new
                        {
                            beginAtZero = true,
                            ticks = new { color = "#9CA3AF" },
                            grid = new { color = "rgba(255,255,255,0.08)" }
                        }
                    }
                }
            };
        }

        try
        {
            var reqBody = JsonSerializer.Serialize(new
            {
                version = "4",
                width = 720,
                height = 300,
                backgroundColor = "#131417",
                format = "png",
                chart = chartConfig
            });
            using var content = new StringContent(reqBody, System.Text.Encoding.UTF8, "application/json");
            using var resp = await _githubHttp.PostAsync("https://quickchart.io/chart", content, ct);
            if (!resp.IsSuccessStatusCode) return null;
            var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
            return bytes.Length > 100 ? bytes : null;
        }
        catch
        {
            return null;
        }
    }

    private string ReadInstalledVersion()
    {
        try
        {
            if (File.Exists(VersionPath)) return File.ReadAllText(VersionPath).Trim();
            if (File.Exists(_markerPath)) return File.ReadAllText(_markerPath).Trim();
        }
        catch { }
        return "v1.0.0";
    }

    private async Task<(string? Tag, string Url)> FetchLatestReleaseAsync(bool forceRefresh)
    {
        if (!forceRefresh && _latestCache.HasValue && DateTimeOffset.UtcNow - _latestCache.Value.CheckedAt < TimeSpan.FromMinutes(15))
            return (_latestCache.Value.Tag, _latestCache.Value.Url);

        try
        {
            using var resp = await _githubHttp.GetAsync($"https://api.github.com/repos/{RepoSlug}/releases/latest");
            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                var tag = doc.RootElement.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
                var url = doc.RootElement.TryGetProperty("html_url", out var u) ? u.GetString() : null;
                if (!string.IsNullOrWhiteSpace(tag))
                {
                    _latestCache = (tag, string.IsNullOrWhiteSpace(url) ? $"{RepoUrl}/releases" : url!, DateTimeOffset.UtcNow);
                    return (tag, _latestCache.Value.Url);
                }
            }
        }
        catch { }
        return (_latestCache?.Tag ?? "v1.0.0", $"{RepoUrl}/releases");
    }

    private static bool IsNewerVersion(string latest, string current)
    {
        var a = SemverRegex.Match(latest);
        var b = SemverRegex.Match(current);
        if (!a.Success || !b.Success) return false;
        for (var i = 1; i <= 3; i++)
        {
            var va = int.Parse(a.Groups[i].Value);
            var vb = int.Parse(b.Groups[i].Value);
            if (va != vb) return va > vb;
        }
        return false;
    }

    private void LoadState()
    {
        try
        {
            if (File.Exists(_configPath))
                _config = JsonSerializer.Deserialize<SpeedtestConfig>(File.ReadAllText(_configPath), JsonOpts) ?? new();
        }
        catch { _config = new(); }

        try
        {
            if (File.Exists(_historyPath))
                _history = JsonSerializer.Deserialize<List<SpeedtestSample>>(File.ReadAllText(_historyPath), JsonOpts) ?? [];
        }
        catch { _history = []; }
    }

    private void SaveConfigLocked() => WritePrivate(_configPath, JsonSerializer.Serialize(_config, JsonOpts));
    private void SaveHistoryLocked() => WritePrivate(_historyPath, JsonSerializer.Serialize(_history, JsonOpts));

    private static void WritePrivate(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content);
        if (OperatingSystem.IsLinux())
        {
            try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
            catch { }
        }
        File.Move(tmp, path, overwrite: true);
    }
}
