using System.Text.RegularExpressions;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Database;

namespace Linux_Monitor_API.Services.Audit;

public class AuditLogEntry
{
    public long Id { get; set; }
    public long Ts { get; set; }
    public string Timestamp { get; set; } = "";
    public string Category { get; set; } = "system";
    public string Severity { get; set; } = "info";
    public string Action { get; set; } = "";
    public string Actor { get; set; } = "system";
    public string Ip { get; set; } = "-";
    public string Details { get; set; } = "";
    public bool Success { get; set; } = true;
}

public class AuditStats24h
{
    public int Total { get; set; }
    public int FailedLogins { get; set; }
    public int SensitiveCommands { get; set; }
    public int ServiceActions { get; set; }
    public int ModuleActions { get; set; }
}

/// <summary>
/// Journal d'audit persistant en lecture seule côté API (aucun endpoint de suppression).
/// Masque automatiquement les secrets/mots de passe/tokens avant enregistrement.
/// </summary>
public class AuditService
{
    private const int MaxAuditRows = 20_000;

    private static readonly Regex[] SecretPatterns =
    [
        new(@"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*([=:]|\s+)\s*(['""]?)[^\s'""]+(\3)", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100)),
        new(@"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100)),
        new(@"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100)),
        new(@"(?i)(MYSQL_PWD|PGPASSWORD|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN)=[^\s]+", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100)),
        new(@"(?i)(--password|-p|--token|--secret)\s+[^\s]+", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100))
    ];

    private readonly SqliteDb _db;
    private long _insertCounter;

    public AuditService(SqliteDb db)
    {
        _db = db;
    }

    public void Log(
        string category,
        string severity,
        string action,
        string actor,
        string ip,
        string details,
        bool success = true)
    {
        try
        {
            var safeCat = SanitizeField(category, 32, "system").ToLowerInvariant();
            var safeSev = severity.ToLowerInvariant() is "info" or "warn" or "critical" ? severity.ToLowerInvariant() : "info";
            var safeAction = SanitizeField(action, 120, "action");
            var safeActor = SanitizeField(actor, 64, "system");
            var safeIp = SanitizeField(ip, 64, "-");
            var safeDetails = RedactSecrets(SanitizeField(details, 600, ""));

            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
INSERT INTO audit_logs (ts, category, severity, action, actor, ip, details, success)
VALUES ($ts, $cat, $sev, $act, $actor, $ip, $det, $ok);";
            cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$cat", safeCat);
            cmd.Parameters.AddWithValue("$sev", safeSev);
            cmd.Parameters.AddWithValue("$act", safeAction);
            cmd.Parameters.AddWithValue("$actor", safeActor);
            cmd.Parameters.AddWithValue("$ip", safeIp);
            cmd.Parameters.AddWithValue("$det", safeDetails);
            cmd.Parameters.AddWithValue("$ok", success ? 1 : 0);
            cmd.ExecuteNonQuery();

            if (Interlocked.Increment(ref _insertCounter) % 500 == 0)
                TrimOverflowRows(conn);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"AuditService write error: {ex.Message}");
        }
    }

    public List<AuditLogEntry> Query(string? category = null, string? severity = null, string? search = null, int limit = 200)
    {
        limit = Math.Clamp(limit, 1, 500);
        var results = new List<AuditLogEntry>();

        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();

        var clauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(category) && !category.Equals("all", StringComparison.OrdinalIgnoreCase))
        {
            clauses.Add("category = $cat");
            cmd.Parameters.AddWithValue("$cat", category.Trim().ToLowerInvariant());
        }

        if (!string.IsNullOrWhiteSpace(severity) && !severity.Equals("all", StringComparison.OrdinalIgnoreCase))
        {
            clauses.Add("severity = $sev");
            cmd.Parameters.AddWithValue("$sev", severity.Trim().ToLowerInvariant());
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            clauses.Add("(action LIKE $q OR actor LIKE $q OR ip LIKE $q OR details LIKE $q)");
            cmd.Parameters.AddWithValue("$q", $"%{search.Trim()}%");
        }

        var where = clauses.Count > 0 ? "WHERE " + string.Join(" AND ", clauses) : "";
        cmd.CommandText = $@"
SELECT id, ts, category, severity, action, actor, ip, details, success
FROM audit_logs
{where}
ORDER BY ts DESC, id DESC
LIMIT $limit;";
        cmd.Parameters.AddWithValue("$limit", limit);

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var ts = reader.GetInt64(1);
            results.Add(new AuditLogEntry
            {
                Id = reader.GetInt64(0),
                Ts = ts,
                Timestamp = DateTimeOffset.FromUnixTimeSeconds(ts).ToString("O"),
                Category = reader.GetString(2),
                Severity = reader.GetString(3),
                Action = reader.GetString(4),
                Actor = reader.GetString(5),
                Ip = reader.GetString(6),
                Details = reader.GetString(7),
                Success = reader.GetInt32(8) == 1
            });
        }

        return results;
    }

    public AuditStats24h GetStatsLast24h()
    {
        var sinceTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 86400L;
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT
    COUNT(*),
    COALESCE(SUM(CASE WHEN category = 'auth' AND success = 0 THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN category = 'security' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN category = 'services' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN category = 'modules' THEN 1 ELSE 0 END), 0)
FROM audit_logs
WHERE ts >= $since;";
        cmd.Parameters.AddWithValue("$since", sinceTs);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return new AuditStats24h();

        return new AuditStats24h
        {
            Total = reader.GetInt32(0),
            FailedLogins = reader.GetInt32(1),
            SensitiveCommands = reader.GetInt32(2),
            ServiceActions = reader.GetInt32(3),
            ModuleActions = reader.GetInt32(4)
        };
    }

    public static string RedactSecrets(string input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var output = input;
        foreach (var regex in SecretPatterns)
        {
            try
            {
                output = regex.Replace(output, m =>
                {
                    if (m.Value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                        return "https://discord.com/api/webhooks/[REDACTED]";
                    if (m.Value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                        return "Bearer [REDACTED]";
                    var eqIdx = m.Value.IndexOf('=');
                    if (eqIdx > 0) return m.Value[..(eqIdx + 1)] + "[REDACTED]";
                    var spIdx = m.Value.IndexOf(' ');
                    if (spIdx > 0) return m.Value[..(spIdx + 1)] + "[REDACTED]";
                    return "[REDACTED]";
                });
            }
            catch { }
        }
        return output;
    }

    /// <summary>
    /// IP de la connexion. Ne jamais lire X-Forwarded-For ou CF-Connecting-IP ici : n'importe quel client
    /// peut les inventer. UseForwardedHeaders (Program.cs) les applique déjà pour les proxys de confiance.
    /// </summary>
    public static string GetClientIp(HttpContext context)
    {
        var ip = context.Connection.RemoteIpAddress;
        if (ip == null) return "unknown";
        return (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
    }

    public static string GetActor(HttpContext context, AuthService auth)
    {
        var current = auth.GetCurrentUser(context);
        if (current != null) return current.Username;
        return auth.IsEnabled ? auth.Username : "panel (sans auth)";
    }

    private static string SanitizeField(string? value, int maxLen, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var clean = value.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return clean.Length > maxLen ? clean[..maxLen] + "…" : clean;
    }

    private static void TrimOverflowRows(Microsoft.Data.Sqlite.SqliteConnection conn)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
DELETE FROM audit_logs
WHERE id NOT IN (
    SELECT id FROM audit_logs ORDER BY ts DESC, id DESC LIMIT $max
);";
        cmd.Parameters.AddWithValue("$max", MaxAuditRows);
        cmd.ExecuteNonQuery();
    }
}
