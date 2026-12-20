using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Linux_Monitor_API.Services.Version;

public class ComponentVersionInfo
{
    public string Current { get; set; } = "v0.0.0";
    public string? Latest { get; set; }
    public bool UpdateAvailable { get; set; }
    public string ReleaseUrl { get; set; } = "";
}

public class SystemVersionInfo
{
    public ComponentVersionInfo Api { get; set; } = new();
    public ComponentVersionInfo Dashboard { get; set; } = new();
    public string CheckedAt { get; set; } = "";
}

public class VersionService
{
    private const string ApiRepo = "Tools-Linux/Linux-Monitor-API";
    private const string DashboardRepo = "Tools-Linux/Linux-Monitor-Dashboard";
    private static readonly Regex SemverRegex = new(@"v?(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly HttpClient _http;
    private readonly SemaphoreSlim _cacheLock = new(1, 1);
    private SystemVersionInfo? _cached;
    private DateTimeOffset _cachedAt = DateTimeOffset.MinValue;

    public string ApiVersion { get; }

    public VersionService()
    {
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Linux-Monitor-API");
        _http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        var asmVer = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? Assembly.GetExecutingAssembly().GetName().Version?.ToString(3)
            ?? "1.0.0";

        // Strip +commitSha metadata if present
        var clean = asmVer.Split('+')[0].Trim();
        ApiVersion = NormalizeVersion(clean);
    }

    public string GetDashboardVersion()
    {
        try
        {
            var distPath = ResolveFrontendDistPath();
            if (!string.IsNullOrEmpty(distPath))
            {
                var versionFile = Path.Combine(distPath, "version.json");
                if (File.Exists(versionFile))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(versionFile));
                    if (doc.RootElement.TryGetProperty("version", out var verProp) &&
                        verProp.ValueKind == JsonValueKind.String)
                    {
                        var v = verProp.GetString();
                        if (!string.IsNullOrWhiteSpace(v))
                            return NormalizeVersion(v);
                    }
                }
            }
        }
        catch { }

        return ApiVersion;
    }

    public async Task<SystemVersionInfo> GetVersionInfoAsync(bool forceRefresh = false)
    {
        if (!forceRefresh && _cached != null && (DateTimeOffset.UtcNow - _cachedAt) < TimeSpan.FromMinutes(15))
            return _cached;

        await _cacheLock.WaitAsync();
        try
        {
            if (!forceRefresh && _cached != null && (DateTimeOffset.UtcNow - _cachedAt) < TimeSpan.FromMinutes(15))
                return _cached;

            var dashCurrent = GetDashboardVersion();
            var apiLatestTask = FetchLatestVersionTagAsync(ApiRepo);
            var dashLatestTask = FetchLatestVersionTagAsync(DashboardRepo);

            await Task.WhenAll(apiLatestTask, dashLatestTask);

            var apiLatest = apiLatestTask.Result;
            var dashLatest = dashLatestTask.Result;

            _cached = new SystemVersionInfo
            {
                Api = new ComponentVersionInfo
                {
                    Current = ApiVersion,
                    Latest = apiLatest.Tag,
                    UpdateAvailable = apiLatest.Tag != null && IsNewerVersion(apiLatest.Tag, ApiVersion),
                    ReleaseUrl = apiLatest.Url ?? $"https://github.com/{ApiRepo}/releases"
                },
                Dashboard = new ComponentVersionInfo
                {
                    Current = dashCurrent,
                    Latest = dashLatest.Tag,
                    UpdateAvailable = dashLatest.Tag != null && IsNewerVersion(dashLatest.Tag, dashCurrent),
                    ReleaseUrl = dashLatest.Url ?? $"https://github.com/{DashboardRepo}/releases"
                },
                CheckedAt = DateTimeOffset.UtcNow.ToString("O")
            };
            _cachedAt = DateTimeOffset.UtcNow;

            return _cached;
        }
        finally
        {
            _cacheLock.Release();
        }
    }

    private async Task<(string? Tag, string? Url)> FetchLatestVersionTagAsync(string repo)
    {
        // 1. Try GitHub latest release first
        try
        {
            using var res = await _http.GetAsync($"https://api.github.com/repos/{repo}/releases/latest");
            if (res.IsSuccessStatusCode)
            {
                var body = await res.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(body);
                var tag = doc.RootElement.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
                var url = doc.RootElement.TryGetProperty("html_url", out var u) ? u.GetString() : null;
                if (!string.IsNullOrWhiteSpace(tag))
                    return (NormalizeVersion(tag), url);
            }
        }
        catch { }

        // 2. Fallback to GitHub tags (highest vX.Y.Z tag)
        try
        {
            using var res = await _http.GetAsync($"https://api.github.com/repos/{repo}/tags?per_page=20");
            if (res.IsSuccessStatusCode)
            {
                var body = await res.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(body);
                string? best = null;
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    var name = item.TryGetProperty("name", out var n) ? n.GetString() : null;
                    if (string.IsNullOrWhiteSpace(name) || !SemverRegex.IsMatch(name)) continue;
                    var normalized = NormalizeVersion(name);
                    if (best == null || IsNewerVersion(normalized, best))
                        best = normalized;
                }

                if (best != null)
                    return (best, $"https://github.com/{repo}/releases/tag/{best}");
            }
        }
        catch { }

        return (null, $"https://github.com/{repo}/releases");
    }

    public static string NormalizeVersion(string raw)
    {
        var match = SemverRegex.Match(raw.Trim());
        if (match.Success)
            return $"v{match.Groups[1].Value}.{match.Groups[2].Value}.{match.Groups[3].Value}";
        return raw.StartsWith('v') || raw.StartsWith('V') ? $"v{raw[1..]}" : $"v{raw}";
    }

    public static bool IsNewerVersion(string candidate, string current)
    {
        var c1 = ParseSemver(candidate);
        var c2 = ParseSemver(current);
        if (c1 == null || c2 == null) return false;
        if (c1.Value.Major != c2.Value.Major) return c1.Value.Major > c2.Value.Major;
        if (c1.Value.Minor != c2.Value.Minor) return c1.Value.Minor > c2.Value.Minor;
        return c1.Value.Patch > c2.Value.Patch;
    }

    private static (int Major, int Minor, int Patch)? ParseSemver(string version)
    {
        var match = SemverRegex.Match(version);
        if (!match.Success) return null;
        return (
            int.Parse(match.Groups[1].Value),
            int.Parse(match.Groups[2].Value),
            int.Parse(match.Groups[3].Value)
        );
    }

    private static string? ResolveFrontendDistPath()
    {
        var env = Environment.GetEnvironmentVariable("FRONTEND_DIST_PATH");
        if (!string.IsNullOrWhiteSpace(env) && Directory.Exists(env))
            return env;

        var wwwroot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        if (Directory.Exists(wwwroot)) return wwwroot;

        var cwdWwwroot = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot");
        if (Directory.Exists(cwdWwwroot)) return cwdWwwroot;

        return null;
    }
}
