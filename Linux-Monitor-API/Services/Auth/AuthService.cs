using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Database;

namespace Linux_Monitor_API.Services.Auth;

public class AuthStoredConfig
{
    /// <summary>Toujours vrai avec un mot de passe. Encore écrit pour les anciennes versions, qui lisent ce champ.</summary>
    public bool Enabled { get; set; }
    public string Username { get; set; } = "admin";
    public string PasswordHash { get; set; } = "";
    public string PasswordSalt { get; set; } = "";
    public string SessionSecret { get; set; } = "";
}

public class AuthConfigUpdateRequest
{
    public bool Enabled { get; set; }
    public string? Username { get; set; }
    public string? Password { get; set; }
}

public class LoginRequest
{
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
}

public class RevokeAllSessionsRequest
{
    public bool KeepCurrent { get; set; } = false;
}

public class PanelSessionInfo
{
    public string Sid { get; set; } = "";
    public string Username { get; set; } = "";
    public string Ip { get; set; } = "";
    public string UserAgent { get; set; } = "";
    public string DeviceLabel { get; set; } = "";
    public string CreatedAt { get; set; } = "";
    public string LastSeen { get; set; } = "";
    public string ExpiresAt { get; set; } = "";
    public bool IsCurrent { get; set; }
}

public class AuthService
{
    public const string SessionCookieName = "lm_session";
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly SqliteDb _db;
    private readonly object _lock = new();
    private readonly string _configPath;
    private readonly string? _configError;
    private AuthStoredConfig _config;
    private readonly ConcurrentDictionary<string, (int Count, DateTimeOffset LockedUntil)> _attempts = new();
    private readonly ConcurrentDictionary<string, long> _lastSeenTouch = new(StringComparer.Ordinal);

    public AuthService(SqliteDb db)
    {
        _db = db;

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        TrySetRestrictiveDirPermissions(dataDir);

        _configPath = Path.Combine(dataDir, "auth.json");
        (_config, _configError) = LoadConfig();
    }

    /// <summary>
    /// Vrai dès qu'un mot de passe existe, ou si auth.json est inutilisable : il faut alors être connecté.
    /// Faux seulement avant la création du premier mot de passe.
    /// </summary>
    public bool IsEnabled
    {
        get { lock (_lock) return _configError != null || !string.IsNullOrEmpty(_config.PasswordHash); }
    }

    public string Username
    {
        get { lock (_lock) return _config.Username; }
    }

    public bool HasPassword
    {
        get { lock (_lock) return !string.IsNullOrEmpty(_config.PasswordHash); }
    }

    public (bool Locked, int RemainingSeconds) CheckRateLimit(string clientIp)
    {
        if (_attempts.TryGetValue(RateLimitKey(clientIp), out var entry) && entry.LockedUntil > DateTimeOffset.UtcNow)
        {
            var secs = (int)Math.Ceiling((entry.LockedUntil - DateTimeOffset.UtcNow).TotalSeconds);
            return (true, Math.Max(1, secs));
        }
        return (false, 0);
    }

    public (bool Ok, string Message, string? Token) UpdateConfig(
        AuthConfigUpdateRequest req,
        string? clientIp = null,
        string? userAgent = null)
    {
        if (!req.Enabled)
            return (false, "La page de connexion est obligatoire : elle ne peut pas être désactivée.", null);

        var username = string.IsNullOrWhiteSpace(req.Username) ? Username : req.Username.Trim();
        if (username.Length < 2 || username.Length > 64)
            return (false, "Le nom d'utilisateur doit contenir entre 2 et 64 caractères.", null);

        // « | » sépare les champs du jeton de session : avec lui, plus aucune connexion ne marcherait
        if (username.Contains('|'))
            return (false, "Le nom d'utilisateur ne peut pas contenir le caractère « | ».", null);

        var hasNewPassword = !string.IsNullOrEmpty(req.Password);
        if (hasNewPassword && req.Password!.Length < 8)
            return (false, "Le mot de passe doit contenir au moins 8 caractères.", null);

        lock (_lock)
        {
            if (_configError != null)
                return (false, _configError, null);

            if (!hasNewPassword && string.IsNullOrEmpty(_config.PasswordHash))
                return (false, "Veuillez définir un mot de passe (8 caractères minimum) pour activer la page de connexion.", null);

            // On travaille sur une copie : si l'enregistrement échoue, la configuration en cours reste valable
            var next = new AuthStoredConfig
            {
                Enabled = true,
                Username = username,
                PasswordHash = _config.PasswordHash,
                PasswordSalt = _config.PasswordSalt,
                SessionSecret = _config.SessionSecret
            };

            if (hasNewPassword)
            {
                var saltBytes = RandomNumberGenerator.GetBytes(16);
                next.PasswordSalt = Convert.ToBase64String(saltBytes);
                next.PasswordHash = HashPassword(req.Password!, saltBytes);
                next.SessionSecret = NewSessionSecret();
            }

            if (!TrySaveConfig(next))
                return (false, "Impossible d'enregistrer auth.json : rien n'a été modifié. Vérifiez l'espace disque et les droits du dossier data.", null);

            _config = next;
            if (hasNewPassword)
                RevokeAllSessionsInDb();

            var token = IssueSessionTokenLocked(username, clientIp ?? "panel", userAgent ?? "Navigateur");
            return (true, "Page de connexion activée.", token);
        }
    }

    public (bool Ok, bool RateLimited, string Message, string? Token) Authenticate(
        string username,
        string password,
        string clientIp,
        string? userAgent = null)
    {
        lock (_lock)
        {
            // Vérifié sous le verrou : sinon une rafale de requêtes simultanées passerait avant le blocage
            var (locked, remaining) = CheckRateLimit(clientIp);
            if (locked)
                return (false, true, $"Trop de tentatives échouées. Réessayez dans {remaining}s.", null);

            if (_configError != null)
                return (false, false, _configError, null);

            if (string.IsNullOrEmpty(_config.PasswordHash))
                return (false, false, "Aucun mot de passe n'est encore défini : terminez d'abord l'installation.", null);

            var validUser = string.Equals(username.Trim(), _config.Username, StringComparison.Ordinal);
            var validPass = VerifyPasswordLocked(password);

            if (!validUser || !validPass)
            {
                RecordFailedAttempt(clientIp);
                return (false, false, "Identifiant ou mot de passe incorrect.", null);
            }

            _attempts.TryRemove(RateLimitKey(clientIp), out _);
            var token = IssueSessionTokenLocked(_config.Username, clientIp, userAgent ?? "");
            return (true, false, "Connexion réussie.", token);
        }
    }

    /// <summary>Vérifie uniquement le mot de passe admin (pour les actions critiques comme Reboot/Shutdown).</summary>
    public (bool Ok, bool RateLimited, string Message) VerifyAdminPassword(string password, string clientIp)
    {
        lock (_lock)
        {
            var (locked, remaining) = CheckRateLimit(clientIp);
            if (locked)
                return (false, true, $"Trop de tentatives échouées. Réessayez dans {remaining}s.");

            if (!_config.Enabled || string.IsNullOrEmpty(_config.PasswordHash))
                return (false, false, "Activez d'abord la page de connexion pour effectuer cette action.");

            if (!VerifyPasswordLocked(password))
            {
                RecordFailedAttempt(clientIp);
                return (false, false, "Mot de passe administrateur incorrect.");
            }

            _attempts.TryRemove(RateLimitKey(clientIp), out _);
            return (true, false, "Mot de passe vérifié.");
        }
    }

    private bool VerifyPasswordLocked(string password)
    {
        if (string.IsNullOrEmpty(_config.PasswordHash) || string.IsNullOrEmpty(_config.PasswordSalt))
            return false;

        var saltBytes = Convert.FromBase64String(_config.PasswordSalt);
        var candidateHash = HashPassword(password, saltBytes);
        var expectedBytes = Convert.FromBase64String(_config.PasswordHash);
        var actualBytes = Convert.FromBase64String(candidateHash);
        return CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
    }

    /// <summary>Un client IPv6 dispose d'un /64 entier : on bloque ce préfixe, pas une seule adresse.</summary>
    private static string RateLimitKey(string clientIp) =>
        IPAddress.TryParse(clientIp, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6
            ? Convert.ToHexString(ip.GetAddressBytes(), 0, 8)
            : clientIp;

    public void RecordFailedAttempt(string clientIp)
    {
        _attempts.AddOrUpdate(
            RateLimitKey(clientIp),
            _ => (1, DateTimeOffset.MinValue),
            (_, prev) =>
            {
                var nextCount = prev.LockedUntil > DateTimeOffset.UtcNow ? prev.Count : prev.Count + 1;
                if (nextCount >= MaxFailedAttempts)
                    return (0, DateTimeOffset.UtcNow.Add(LockoutDuration));
                return (nextCount, DateTimeOffset.MinValue);
            });
    }

    public bool ValidateRequest(HttpContext context)
    {
        if (!IsEnabled) return false;

        var token = ExtractTokenFromContext(context);
        if (string.IsNullOrWhiteSpace(token)) return false;

        var (valid, sid) = ValidateTokenWithSid(token);
        if (!valid) return false;

        if (!string.IsNullOrEmpty(sid))
        {
            if (IsSessionRevoked(sid)) return false;
            TouchSessionLastSeen(sid, AuditService.GetClientIp(context));
        }

        return true;
    }

    public string? GetCurrentSessionId(HttpContext context)
    {
        var token = ExtractTokenFromContext(context);
        if (string.IsNullOrWhiteSpace(token)) return null;
        var (valid, sid) = ValidateTokenWithSid(token);
        return valid ? sid : null;
    }

    public List<PanelSessionInfo> GetActiveSessions(HttpContext context)
    {
        var currentSid = GetCurrentSessionId(context);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var list = new List<PanelSessionInfo>();

        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
SELECT sid, username, ip, user_agent, device_label, created_at, last_seen, expires_at
FROM panel_sessions
WHERE revoked = 0 AND expires_at > $now
ORDER BY last_seen DESC;";
            cmd.Parameters.AddWithValue("$now", now);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var sid = reader.GetString(0);
                list.Add(new PanelSessionInfo
                {
                    Sid = sid,
                    Username = reader.GetString(1),
                    Ip = reader.GetString(2),
                    UserAgent = reader.GetString(3),
                    DeviceLabel = reader.GetString(4),
                    CreatedAt = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(5)).ToString("O"),
                    LastSeen = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(6)).ToString("O"),
                    ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(7)).ToString("O"),
                    IsCurrent = !string.IsNullOrEmpty(currentSid) && string.Equals(sid, currentSid, StringComparison.Ordinal)
                });
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to list panel sessions: {ex.Message}");
        }

        return list;
    }

    public bool RevokeSession(string sid)
    {
        if (string.IsNullOrWhiteSpace(sid) || sid.Length > 64) return false;
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE panel_sessions SET revoked = 1 WHERE sid = $sid AND revoked = 0;";
            cmd.Parameters.AddWithValue("$sid", sid.Trim());
            var affected = cmd.ExecuteNonQuery();
            _lastSeenTouch.TryRemove(sid.Trim(), out _);
            return affected > 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Révoque instantanément toutes les sessions en régénérant le secret cryptographique HMAC.
    /// Si keepCurrent == true, ré-émet une nouvelle session fraîche pour l'appareil courant.
    /// Saved == false : le nouveau secret n'a pas pu être écrit et serait perdu au redémarrage.
    /// </summary>
    public (bool Saved, int RevokedCount, string? NewToken) RevokeAllSessions(bool keepCurrent, HttpContext context)
    {
        bool saved;
        int count;
        string? newToken = null;

        lock (_lock)
        {
            // Rotation immédiate du secret de session -> invalide TOUS les tokens existants (même legacy)
            _config.SessionSecret = NewSessionSecret();
            saved = TrySaveConfig(_config);

            count = RevokeAllSessionsInDb();
            _lastSeenTouch.Clear();

            if (keepCurrent && _config.Enabled)
            {
                var ip = AuditService.GetClientIp(context);
                var ua = context.Request.Headers.UserAgent.ToString();
                newToken = IssueSessionTokenLocked(_config.Username, ip, ua);
                SetSessionCookie(context, newToken);
            }
            else
            {
                ClearSessionCookie(context);
            }
        }

        return (saved, count, newToken);
    }

    public void LogoutSession(HttpContext context)
    {
        var sid = GetCurrentSessionId(context);
        if (!string.IsNullOrEmpty(sid))
            RevokeSession(sid);
        ClearSessionCookie(context);
    }

    private string? ExtractTokenFromContext(HttpContext context)
    {
        if (context.Request.Cookies.TryGetValue(SessionCookieName, out var cookieToken) &&
            !string.IsNullOrWhiteSpace(cookieToken))
        {
            return cookieToken;
        }

        if (context.Request.Headers.TryGetValue("Authorization", out var authHeader))
        {
            var raw = authHeader.ToString();
            if (raw.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return raw[7..].Trim();
        }

        if (context.WebSockets.IsWebSocketRequest &&
            context.Request.Query.TryGetValue("token", out var qToken))
        {
            return qToken.ToString();
        }

        return null;
    }

    public bool ValidateToken(string token) => ValidateTokenWithSid(token).Valid;

    private (bool Valid, string? Sid) ValidateTokenWithSid(string token)
    {
        try
        {
            var parts = token.Split('.');
            if (parts.Length != 2) return (false, null);

            var payloadBytes = Base64UrlDecode(parts[0]);
            var sigBytes = Base64UrlDecode(parts[1]);

            string secret;
            string expectedUser;
            lock (_lock)
            {
                secret = _config.SessionSecret;
                expectedUser = _config.Username;
            }

            if (string.IsNullOrEmpty(secret)) return (false, null);

            using var hmac = new HMACSHA256(Convert.FromBase64String(secret));
            var computed = hmac.ComputeHash(payloadBytes);
            if (!CryptographicOperations.FixedTimeEquals(computed, sigBytes))
                return (false, null);

            var payload = Encoding.UTF8.GetString(payloadBytes);
            var segs = payload.Split('|');
            if (segs.Length < 2 || segs.Length > 3) return (false, null);

            var user = segs[0];
            if (!long.TryParse(segs[1], out var expUnix)) return (false, null);
            if (!string.Equals(user, expectedUser, StringComparison.Ordinal)) return (false, null);
            if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= expUnix) return (false, null);

            var sid = segs.Length == 3 ? segs[2] : null;
            return (true, sid);
        }
        catch
        {
            return (false, null);
        }
    }

    public void SetSessionCookie(HttpContext context, string token) =>
        context.Response.Cookies.Append(SessionCookieName, token, PrivateCookieOptions(context, TimeSpan.FromDays(7)));

    /// <summary>Options communes aux cookies du panel (session et code d'installation).</summary>
    public static CookieOptions PrivateCookieOptions(HttpContext context, TimeSpan maxAge)
    {
        var isHttps = context.Request.IsHttps ||
                      string.Equals(context.Request.Headers["X-Forwarded-Proto"], "https", StringComparison.OrdinalIgnoreCase);

        return new CookieOptions
        {
            HttpOnly = true,
            Secure = isHttps,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = maxAge
        };
    }

    public void ClearSessionCookie(HttpContext context)
    {
        context.Response.Cookies.Delete(SessionCookieName, new CookieOptions { Path = "/" });
    }

    private string IssueSessionTokenLocked(string username, string ip, string userAgent)
    {
        if (string.IsNullOrEmpty(_config.SessionSecret))
            _config.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var exp = DateTimeOffset.UtcNow.AddDays(7).ToUnixTimeSeconds();
        var sid = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();

        RecordSessionInDb(sid, username, ip, userAgent, now, exp);

        var payloadBytes = Encoding.UTF8.GetBytes($"{username}|{exp}|{sid}");
        using var hmac = new HMACSHA256(Convert.FromBase64String(_config.SessionSecret));
        var sigBytes = hmac.ComputeHash(payloadBytes);

        return $"{Base64UrlEncode(payloadBytes)}.{Base64UrlEncode(sigBytes)}";
    }

    private void RecordSessionInDb(string sid, string username, string ip, string userAgent, long now, long exp)
    {
        try
        {
            var safeUa = string.IsNullOrWhiteSpace(userAgent) ? "Inconnu" : userAgent.Trim();
            if (safeUa.Length > 220) safeUa = safeUa[..220];
            var deviceLabel = ParseDeviceLabel(safeUa);

            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
INSERT OR REPLACE INTO panel_sessions (sid, username, ip, user_agent, device_label, created_at, last_seen, expires_at, revoked)
VALUES ($sid, $user, $ip, $ua, $dev, $now, $now, $exp, 0);";
            cmd.Parameters.AddWithValue("$sid", sid);
            cmd.Parameters.AddWithValue("$user", username);
            cmd.Parameters.AddWithValue("$ip", string.IsNullOrWhiteSpace(ip) ? "unknown" : ip);
            cmd.Parameters.AddWithValue("$ua", safeUa);
            cmd.Parameters.AddWithValue("$dev", deviceLabel);
            cmd.Parameters.AddWithValue("$now", now);
            cmd.Parameters.AddWithValue("$exp", exp);
            cmd.ExecuteNonQuery();

            // Nettoyage des sessions expirées depuis > 30 jours
            using var clean = conn.CreateCommand();
            clean.CommandText = "DELETE FROM panel_sessions WHERE expires_at < $old;";
            clean.Parameters.AddWithValue("$old", now - 30L * 86400);
            clean.ExecuteNonQuery();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to record session: {ex.Message}");
        }
    }

    private bool IsSessionRevoked(string sid)
    {
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT revoked FROM panel_sessions WHERE sid = $sid LIMIT 1;";
            cmd.Parameters.AddWithValue("$sid", sid);
            var val = cmd.ExecuteScalar();
            if (val == null || val == DBNull.Value) return true;
            return Convert.ToInt32(val) == 1;
        }
        catch
        {
            return false;
        }
    }

    private void TouchSessionLastSeen(string sid, string ip)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (_lastSeenTouch.TryGetValue(sid, out var last) && (now - last) < 30)
            return;
        _lastSeenTouch[sid] = now;

        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE panel_sessions SET last_seen = $now, ip = $ip WHERE sid = $sid AND revoked = 0;";
            cmd.Parameters.AddWithValue("$now", now);
            cmd.Parameters.AddWithValue("$ip", ip);
            cmd.Parameters.AddWithValue("$sid", sid);
            cmd.ExecuteNonQuery();
        }
        catch { }
    }

    private int RevokeAllSessionsInDb()
    {
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE panel_sessions SET revoked = 1 WHERE revoked = 0;";
            return cmd.ExecuteNonQuery();
        }
        catch
        {
            return 0;
        }
    }

    private static string ParseDeviceLabel(string ua)
    {
        if (string.IsNullOrWhiteSpace(ua)) return "Navigateur inconnu";
        var lower = ua.ToLowerInvariant();

        if (lower.Contains("curl/")) return "CLI · curl";

        string browser =
            lower.Contains("edg/") ? "Edge" :
            lower.Contains("opr/") || lower.Contains("opera") ? "Opera" :
            lower.Contains("firefox/") ? "Firefox" :
            lower.Contains("chrome/") || lower.Contains("crios/") ? "Chrome" :
            lower.Contains("safari/") ? "Safari" : "Navigateur";

        string os =
            lower.Contains("iphone") ? "iPhone" :
            lower.Contains("ipad") ? "iPad" :
            lower.Contains("android") ? "Android" :
            lower.Contains("windows") ? "Windows" :
            lower.Contains("mac os x") || lower.Contains("macintosh") ? "macOS" :
            lower.Contains("linux") ? "Linux" : "Appareil";

        return $"{browser} · {os}";
    }

    private static string NewSessionSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static string HashPassword(string password, byte[] salt)
    {
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
        return Convert.ToBase64String(hash);
    }

    private static string Base64UrlEncode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            _ => padded
        };
        return Convert.FromBase64String(padded);
    }

    /// <summary>
    /// Fichier absent : aucun mot de passe n'a été créé. Fichier présent mais inutilisable : l'accès est
    /// bloqué, car l'ignorer reviendrait à retirer le mot de passe.
    /// </summary>
    private (AuthStoredConfig Config, string? Error) LoadConfig()
    {
        var noPassword = new AuthStoredConfig { SessionSecret = NewSessionSecret() };

        try
        {
            TrySetRestrictiveFilePermissions(_configPath);
            var stored = JsonSerializer.Deserialize<AuthStoredConfig>(File.ReadAllText(_configPath), JsonOptions)
                         ?? throw new JsonException("fichier vide");

            if (string.IsNullOrEmpty(stored.PasswordHash))
                return (noPassword, null);

            // Un mot de passe enregistré est toujours exigé, même si la connexion avait été désactivée
            stored.Enabled = true;
            if (string.IsNullOrEmpty(stored.SessionSecret))
                stored.SessionSecret = NewSessionSecret();

            // Une valeur abîmée doit être détectée ici, pas à la première connexion
            Convert.FromBase64String(stored.PasswordHash);
            Convert.FromBase64String(stored.SessionSecret);
            if (Convert.FromBase64String(stored.PasswordSalt).Length == 0)
                throw new FormatException("sel du mot de passe manquant");

            return (stored, null);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (noPassword, null);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"{_configPath} est inutilisable, accès bloqué par sécurité : {ex.Message}");
            return (noPassword, "Le fichier auth.json est illisible : l'accès est bloqué par sécurité. Sur le serveur, restaurez-le ou supprimez-le, puis redémarrez linux-monitor.");
        }
    }

    private bool TrySaveConfig(AuthStoredConfig config)
    {
        try
        {
            WritePrivateFile(_configPath, JsonSerializer.Serialize(config, JsonOptions));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Failed to save auth config: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Écrit d'abord un fichier temporaire (chmod 600), puis remplace l'ancien d'un seul coup :
    /// une coupure pendant l'écriture ne peut pas laisser un fichier à moitié écrit.
    /// </summary>
    public static void WritePrivateFile(string path, string content)
    {
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        var tempPath = path + ".tmp";
        using (var stream = new FileStream(tempPath, options))
        {
            stream.Write(Encoding.UTF8.GetBytes(content));
            stream.Flush(flushToDisk: true);
        }

        File.Move(tempPath, path, overwrite: true);
    }

    public static void TrySetRestrictiveFilePermissions(string path)
    {
        try
        {
            if (OperatingSystem.IsLinux())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch { }
    }

    public static void TrySetRestrictiveDirPermissions(string path)
    {
        try
        {
            if (OperatingSystem.IsLinux())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch { }
    }
}
