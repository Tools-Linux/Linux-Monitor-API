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

public static class PanelRoles
{
    public const string Admin = "admin";
    public const string Operator = "operator";
    public const string Viewer = "viewer";

    public static string Normalize(string? role)
    {
        var r = (role ?? "").Trim().ToLowerInvariant();
        return r switch
        {
            Admin => Admin,
            Operator => Operator,
            Viewer => Viewer,
            _ => Viewer
        };
    }

    public static bool IsValid(string? role)
    {
        var r = (role ?? "").Trim().ToLowerInvariant();
        return r is Admin or Operator or Viewer;
    }

    public static string LabelFr(string role) => Normalize(role) switch
    {
        Admin => "Administrateur",
        Operator => "Opérateur",
        _ => "Lecteur"
    };
}

public class AuthenticatedUser
{
    public string Username { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Role { get; set; } = PanelRoles.Admin;
    public bool IsPrimaryAdmin { get; set; }
    public string? Sid { get; set; }
}

public class PanelUserInfo
{
    public long Id { get; set; }
    public string Username { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Role { get; set; } = PanelRoles.Viewer;
    public bool Enabled { get; set; } = true;
    public bool IsPrimaryAdmin { get; set; }
    public string CreatedAt { get; set; } = "";
    public string CreatedBy { get; set; } = "";
    public string? LastLoginAt { get; set; }
    public int ActiveSessions { get; set; }
}

public class CreatePanelUserRequest
{
    public string Username { get; set; } = "";
    public string? DisplayName { get; set; }
    public string Role { get; set; } = PanelRoles.Viewer;
    public string Password { get; set; } = "";
}

public class UpdatePanelUserRequest
{
    public string? DisplayName { get; set; }
    public string? Role { get; set; }
    public bool? Enabled { get; set; }
    public string? Password { get; set; }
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

            var token = IssueSessionTokenLocked(username, PanelRoles.Admin, clientIp ?? "panel", userAgent ?? "Navigateur");
            return (true, "Page de connexion activée.", token);
        }
    }

    public (bool Ok, bool RateLimited, string Message, string? Token) Authenticate(
        string username,
        string password,
        string clientIp,
        string? userAgent = null)
    {
        var (ok, rl, msg, token, _) = AuthenticateWithUser(username, password, clientIp, userAgent);
        return (ok, rl, msg, token);
    }

    public (bool Ok, bool RateLimited, string Message, string? Token, AuthenticatedUser? User) AuthenticateWithUser(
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
                return (false, true, $"Trop de tentatives échouées. Réessayez dans {remaining}s.", null, null);

            if (_configError != null)
                return (false, false, _configError, null, null);

            if (string.IsNullOrEmpty(_config.PasswordHash))
                return (false, false, "Aucun mot de passe n'est encore défini : terminez d'abord l'installation.", null, null);

            var cleanUser = (username ?? "").Trim();

            // 1. Compte administrateur principal (auth.json)
            if (string.Equals(cleanUser, _config.Username, StringComparison.Ordinal))
            {
                if (!VerifyPasswordLocked(password))
                {
                    RecordFailedAttempt(clientIp);
                    return (false, false, "Identifiant ou mot de passe incorrect.", null, null);
                }

                _attempts.TryRemove(RateLimitKey(clientIp), out _);
                var token = IssueSessionTokenLocked(_config.Username, PanelRoles.Admin, clientIp, userAgent ?? "");
                var user = new AuthenticatedUser
                {
                    Username = _config.Username,
                    DisplayName = _config.Username,
                    Role = PanelRoles.Admin,
                    IsPrimaryAdmin = true
                };
                return (true, false, "Connexion réussie.", token, user);
            }

            // 2. Comptes multi-utilisateurs stockés dans SQLite (indépendants des comptes Linux)
            var dbUser = FindSecondaryUserByUsername(cleanUser);
            if (dbUser == null || !dbUser.Value.Enabled || !VerifyPasswordHash(password, dbUser.Value.Hash, dbUser.Value.Salt))
            {
                RecordFailedAttempt(clientIp);
                var msg = dbUser != null && !dbUser.Value.Enabled
                    ? "Ce compte a été désactivé par un administrateur."
                    : "Identifiant ou mot de passe incorrect.";
                return (false, false, msg, null, null);
            }

            _attempts.TryRemove(RateLimitKey(clientIp), out _);
            TouchUserLastLogin(dbUser.Value.Id);
            var secondaryRole = PanelRoles.Normalize(dbUser.Value.Role);
            var secondaryToken = IssueSessionTokenLocked(dbUser.Value.Username, secondaryRole, clientIp, userAgent ?? "");
            var authUser = new AuthenticatedUser
            {
                Username = dbUser.Value.Username,
                DisplayName = string.IsNullOrWhiteSpace(dbUser.Value.DisplayName) ? dbUser.Value.Username : dbUser.Value.DisplayName,
                Role = secondaryRole,
                IsPrimaryAdmin = false
            };
            return (true, false, "Connexion réussie.", secondaryToken, authUser);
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

    private bool VerifyPasswordLocked(string password) =>
        VerifyPasswordHash(password, _config.PasswordHash, _config.PasswordSalt);

    private static bool VerifyPasswordHash(string password, string storedHash, string storedSalt)
    {
        if (string.IsNullOrEmpty(storedHash) || string.IsNullOrEmpty(storedSalt))
            return false;

        try
        {
            var saltBytes = Convert.FromBase64String(storedSalt);
            var candidateHash = HashPassword(password, saltBytes);
            var expectedBytes = Convert.FromBase64String(storedHash);
            var actualBytes = Convert.FromBase64String(candidateHash);
            return CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
        }
        catch
        {
            return false;
        }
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

    public bool ValidateRequest(HttpContext context) => GetCurrentUser(context) != null;

    public AuthenticatedUser? GetCurrentUser(HttpContext context)
    {
        if (!IsEnabled) return null;

        var token = ExtractTokenFromContext(context);
        if (string.IsNullOrWhiteSpace(token)) return null;

        var user = ValidateTokenUser(token);
        if (user == null) return null;

        if (!string.IsNullOrEmpty(user.Sid))
        {
            if (IsSessionRevoked(user.Sid)) return null;
            TouchSessionLastSeen(user.Sid, AuditService.GetClientIp(context));
        }

        return user;
    }

    public string? GetCurrentSessionId(HttpContext context) => GetCurrentUser(context)?.Sid;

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
                var current = GetCurrentUser(context);
                var targetUser = current?.Username ?? _config.Username;
                var targetRole = current?.Role ?? PanelRoles.Admin;
                newToken = IssueSessionTokenLocked(targetUser, targetRole, ip, ua);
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

    public bool ValidateToken(string token) => ValidateTokenUser(token) != null;

    private AuthenticatedUser? ValidateTokenUser(string token)
    {
        try
        {
            var parts = token.Split('.');
            if (parts.Length != 2) return null;

            var payloadBytes = Base64UrlDecode(parts[0]);
            var sigBytes = Base64UrlDecode(parts[1]);

            string secret;
            string primaryUser;
            lock (_lock)
            {
                secret = _config.SessionSecret;
                primaryUser = _config.Username;
            }

            if (string.IsNullOrEmpty(secret)) return null;

            using var hmac = new HMACSHA256(Convert.FromBase64String(secret));
            var computed = hmac.ComputeHash(payloadBytes);
            if (!CryptographicOperations.FixedTimeEquals(computed, sigBytes))
                return null;

            var payload = Encoding.UTF8.GetString(payloadBytes);
            var segs = payload.Split('|');
            if (segs.Length < 2 || segs.Length > 4) return null;

            var user = segs[0];
            if (!long.TryParse(segs[1], out var expUnix)) return null;
            if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= expUnix) return null;

            var sid = segs.Length >= 3 ? segs[2] : null;

            // 1. Compte administrateur principal (auth.json)
            if (string.Equals(user, primaryUser, StringComparison.Ordinal))
            {
                return new AuthenticatedUser
                {
                    Username = primaryUser,
                    DisplayName = primaryUser,
                    Role = PanelRoles.Admin,
                    IsPrimaryAdmin = true,
                    Sid = sid
                };
            }

            // 2. Compte secondaire SQLite : vérifie qu'il existe toujours et est actif
            var dbUser = FindSecondaryUserByUsername(user);
            if (dbUser == null || !dbUser.Value.Enabled)
                return null;

            return new AuthenticatedUser
            {
                Username = dbUser.Value.Username,
                DisplayName = string.IsNullOrWhiteSpace(dbUser.Value.DisplayName) ? dbUser.Value.Username : dbUser.Value.DisplayName,
                Role = PanelRoles.Normalize(dbUser.Value.Role),
                IsPrimaryAdmin = false,
                Sid = sid
            };
        }
        catch
        {
            return null;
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

    private string IssueSessionTokenLocked(string username, string role, string ip, string userAgent)
    {
        if (string.IsNullOrEmpty(_config.SessionSecret))
            _config.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var exp = DateTimeOffset.UtcNow.AddDays(7).ToUnixTimeSeconds();
        var sid = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();

        RecordSessionInDb(sid, username, ip, userAgent, now, exp);

        var payloadBytes = Encoding.UTF8.GetBytes($"{username}|{exp}|{sid}|{PanelRoles.Normalize(role)}");
        using var hmac = new HMACSHA256(Convert.FromBase64String(_config.SessionSecret));
        var sigBytes = hmac.ComputeHash(payloadBytes);

        return $"{Base64UrlEncode(payloadBytes)}.{Base64UrlEncode(sigBytes)}";
    }

    // ─── Multi-utilisateurs SQLite & RBAC ─────────────────────────────────────

    public static (bool Allowed, string? Reason) CheckRoutePermission(string role, string method, PathString path)
    {
        var normalized = PanelRoles.Normalize(role);
        if (normalized == PanelRoles.Admin)
            return (true, null);

        var p = (path.Value ?? "").ToLowerInvariant();
        var isRead = HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method);

        // Toujours autoriser les routes d'auth courante / logout / status
        if (p == "/api/auth/status" || p == "/api/auth/logout")
            return (true, null);

        // Espace Administration strictement réservé aux Administrateurs
        if (p.StartsWith("/api/admin"))
            return (false, "Accès réservé aux Administrateurs.");

        // Grade Lecteur (Viewer) : lecture seule stricte
        if (normalized == PanelRoles.Viewer)
        {
            if (isRead || p.StartsWith("/ws/"))
            {
                if (p.StartsWith("/api/auth/sessions"))
                    return (false, "Seuls les Administrateurs peuvent consulter les sessions actives.");
                return (true, null);
            }
            return (false, "Votre grade (Lecteur) est en lecture seule : cette action n'est pas autorisée.");
        }

        // Grade Opérateur : exploitation courante autorisée, actions sensibles réservées aux Administrateurs
        if (normalized == PanelRoles.Operator)
        {
            if (p.StartsWith("/api/auth/config") || p.StartsWith("/api/auth/sessions"))
                return (false, "Seuls les Administrateurs peuvent modifier la sécurité ou les sessions.");

            if (p.StartsWith("/api/system/power"))
                return (false, "Seuls les Administrateurs peuvent redémarrer ou éteindre le serveur.");

            if (p.StartsWith("/api/version/update") && !isRead)
                return (false, "Seuls les Administrateurs peuvent lancer une mise à jour de Linux-Monitor.");

            if (p.StartsWith("/api/alerts/config") && !isRead)
                return (false, "Seuls les Administrateurs peuvent modifier la configuration des alertes Discord.");

            if (p.StartsWith("/api/firewall") && !isRead)
                return (false, "Seuls les Administrateurs peuvent modifier les règles du pare-feu.");

            if (p.StartsWith("/api/nodes") && !isRead)
                return (false, "Seuls les Administrateurs peuvent gérer les serveurs / Nodes.");

            if (p.StartsWith("/api/modules/") && !isRead &&
                (p.EndsWith("/install") || p.EndsWith("/update") || p.EndsWith("/uninstall")))
                return (false, "Seuls les Administrateurs peuvent installer, mettre à jour ou supprimer un module.");

            return (true, null);
        }

        return (false, "Accès refusé.");
    }

    private (long Id, string Username, string DisplayName, string Role, string Hash, string Salt, bool Enabled)?
        FindSecondaryUserByUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username)) return null;
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
SELECT id, username, display_name, role, password_hash, password_salt, enabled
FROM panel_users
WHERE username = $u COLLATE NOCASE
LIMIT 1;";
            cmd.Parameters.AddWithValue("$u", username.Trim());
            using var r = cmd.ExecuteReader();
            if (!r.Read()) return null;
            return (
                r.GetInt64(0),
                r.GetString(1),
                r.GetString(2),
                r.GetString(3),
                r.GetString(4),
                r.GetString(5),
                r.GetInt32(6) == 1
            );
        }
        catch
        {
            return null;
        }
    }

    private void TouchUserLastLogin(long userId)
    {
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE panel_users SET last_login_at = $now WHERE id = $id;";
            cmd.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$id", userId);
            cmd.ExecuteNonQuery();
        }
        catch { }
    }

    public List<PanelUserInfo> ListUsers()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var sessionCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var conn = _db.OpenConnection();
            using var scmd = conn.CreateCommand();
            scmd.CommandText = @"
SELECT username, COUNT(*) FROM panel_sessions
WHERE revoked = 0 AND expires_at > $now
GROUP BY username;";
            scmd.Parameters.AddWithValue("$now", now);
            using var sr = scmd.ExecuteReader();
            while (sr.Read())
                sessionCounts[sr.GetString(0)] = sr.GetInt32(1);
        }
        catch { }

        var result = new List<PanelUserInfo>();
        string primaryUser;
        lock (_lock) primaryUser = _config.Username;

        result.Add(new PanelUserInfo
        {
            Id = 0,
            Username = primaryUser,
            DisplayName = $"{primaryUser} (Compte principal)",
            Role = PanelRoles.Admin,
            Enabled = true,
            IsPrimaryAdmin = true,
            CreatedAt = "",
            CreatedBy = "setup",
            ActiveSessions = sessionCounts.GetValueOrDefault(primaryUser, 0)
        });

        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
SELECT id, username, display_name, role, enabled, created_at, created_by, last_login_at
FROM panel_users
ORDER BY id ASC;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var uname = r.GetString(1);
                result.Add(new PanelUserInfo
                {
                    Id = r.GetInt64(0),
                    Username = uname,
                    DisplayName = r.GetString(2),
                    Role = PanelRoles.Normalize(r.GetString(3)),
                    Enabled = r.GetInt32(4) == 1,
                    IsPrimaryAdmin = false,
                    CreatedAt = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(5)).ToString("O"),
                    CreatedBy = r.GetString(6),
                    LastLoginAt = r.IsDBNull(7) ? null : DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(7)).ToString("O"),
                    ActiveSessions = sessionCounts.GetValueOrDefault(uname, 0)
                });
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to list panel users: {ex.Message}");
        }

        return result;
    }

    public (bool Ok, string Message, PanelUserInfo? User) CreateUser(CreatePanelUserRequest req, string createdBy)
    {
        var username = (req.Username ?? "").Trim();
        if (username.Length < 2 || username.Length > 48)
            return (false, "L'identifiant doit contenir entre 2 et 48 caractères.", null);

        if (!System.Text.RegularExpressions.Regex.IsMatch(username, @"^[a-zA-Z0-9._-]+$"))
            return (false, "L'identifiant ne peut contenir que lettres, chiffres, points, tirets et underscores.", null);

        if (!PanelRoles.IsValid(req.Role))
            return (false, "Grade invalide. Choisissez Administrateur, Opérateur ou Lecteur.", null);

        if (string.IsNullOrEmpty(req.Password) || req.Password.Length < 8)
            return (false, "Le mot de passe doit contenir au moins 8 caractères.", null);

        var displayName = (req.DisplayName ?? "").Trim();
        if (string.IsNullOrEmpty(displayName)) displayName = username;
        if (displayName.Length > 80) displayName = displayName[..80];

        lock (_lock)
        {
            if (string.Equals(username, _config.Username, StringComparison.OrdinalIgnoreCase))
                return (false, "Cet identifiant est déjà utilisé par le compte administrateur principal.", null);
        }

        if (FindSecondaryUserByUsername(username) != null)
            return (false, $"Un compte nommé « {username} » existe déjà.", null);

        var saltBytes = RandomNumberGenerator.GetBytes(16);
        var salt = Convert.ToBase64String(saltBytes);
        var hash = HashPassword(req.Password, saltBytes);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var role = PanelRoles.Normalize(req.Role);

        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
INSERT INTO panel_users (username, display_name, role, password_hash, password_salt, enabled, created_at, created_by)
VALUES ($u, $dn, $r, $h, $s, 1, $now, $by);
SELECT last_insert_rowid();";
            cmd.Parameters.AddWithValue("$u", username);
            cmd.Parameters.AddWithValue("$dn", displayName);
            cmd.Parameters.AddWithValue("$r", role);
            cmd.Parameters.AddWithValue("$h", hash);
            cmd.Parameters.AddWithValue("$s", salt);
            cmd.Parameters.AddWithValue("$now", now);
            cmd.Parameters.AddWithValue("$by", createdBy);
            var id = Convert.ToInt64(cmd.ExecuteScalar());

            return (true, $"Compte « {username} » ({PanelRoles.LabelFr(role)}) créé.", new PanelUserInfo
            {
                Id = id,
                Username = username,
                DisplayName = displayName,
                Role = role,
                Enabled = true,
                IsPrimaryAdmin = false,
                CreatedAt = DateTimeOffset.FromUnixTimeSeconds(now).ToString("O"),
                CreatedBy = createdBy,
                ActiveSessions = 0
            });
        }
        catch (Exception ex)
        {
            return (false, $"Erreur lors de la création du compte : {ex.Message}", null);
        }
    }

    public (bool Ok, string Message, string? AffectedUsername) UpdateUser(long id, UpdatePanelUserRequest req)
    {
        if (id <= 0)
            return (false, "Le compte principal ne peut pas être modifié depuis cette route (utilisez Paramètres → Sécurité).", null);

        try
        {
            using var conn = _db.OpenConnection();
            string? username;
            string currentRole;
            bool currentEnabled;
            using (var get = conn.CreateCommand())
            {
                get.CommandText = "SELECT username, role, enabled FROM panel_users WHERE id = $id LIMIT 1;";
                get.Parameters.AddWithValue("$id", id);
                using var r = get.ExecuteReader();
                if (!r.Read()) return (false, "Compte introuvable.", null);
                username = r.GetString(0);
                currentRole = r.GetString(1);
                currentEnabled = r.GetInt32(2) == 1;
            }

            if (req.Role != null && !PanelRoles.IsValid(req.Role))
                return (false, "Grade invalide.", username);

            if (!string.IsNullOrEmpty(req.Password) && req.Password.Length < 8)
                return (false, "Le nouveau mot de passe doit contenir au moins 8 caractères.", username);

            var nextRole = req.Role != null ? PanelRoles.Normalize(req.Role) : currentRole;
            var nextEnabled = req.Enabled ?? currentEnabled;
            var sets = new List<string>();
            using var upd = conn.CreateCommand();

            if (req.DisplayName != null)
            {
                var dn = req.DisplayName.Trim();
                if (dn.Length > 80) dn = dn[..80];
                sets.Add("display_name = $dn");
                upd.Parameters.AddWithValue("$dn", string.IsNullOrEmpty(dn) ? username : dn);
            }
            if (req.Role != null)
            {
                sets.Add("role = $role");
                upd.Parameters.AddWithValue("$role", nextRole);
            }
            if (req.Enabled.HasValue)
            {
                sets.Add("enabled = $en");
                upd.Parameters.AddWithValue("$en", nextEnabled ? 1 : 0);
            }
            if (!string.IsNullOrEmpty(req.Password))
            {
                var saltBytes = RandomNumberGenerator.GetBytes(16);
                sets.Add("password_salt = $salt");
                sets.Add("password_hash = $hash");
                upd.Parameters.AddWithValue("$salt", Convert.ToBase64String(saltBytes));
                upd.Parameters.AddWithValue("$hash", HashPassword(req.Password, saltBytes));
            }

            if (sets.Count == 0)
                return (true, "Aucune modification demandée.", username);

            upd.CommandText = $"UPDATE panel_users SET {string.Join(", ", sets)} WHERE id = $id;";
            upd.Parameters.AddWithValue("$id", id);
            upd.ExecuteNonQuery();

            // Révoque les sessions si le compte est désactivé ou le mot de passe réinitialisé
            if (!nextEnabled || !string.IsNullOrEmpty(req.Password))
                RevokeUserSessions(username);

            return (true, $"Compte « {username} » mis à jour.", username);
        }
        catch (Exception ex)
        {
            return (false, $"Erreur lors de la mise à jour : {ex.Message}", null);
        }
    }

    public (bool Ok, string Message, string? DeletedUsername) DeleteUser(long id)
    {
        if (id <= 0)
            return (false, "Le compte administrateur principal ne peut pas être supprimé.", null);

        try
        {
            using var conn = _db.OpenConnection();
            string? username;
            using (var get = conn.CreateCommand())
            {
                get.CommandText = "SELECT username FROM panel_users WHERE id = $id LIMIT 1;";
                get.Parameters.AddWithValue("$id", id);
                username = get.ExecuteScalar()?.ToString();
            }

            if (string.IsNullOrEmpty(username))
                return (false, "Compte introuvable.", null);

            using (var del = conn.CreateCommand())
            {
                del.CommandText = "DELETE FROM panel_users WHERE id = $id;";
                del.Parameters.AddWithValue("$id", id);
                del.ExecuteNonQuery();
            }

            RevokeUserSessions(username);
            return (true, $"Compte « {username} » supprimé et ses sessions révoquées.", username);
        }
        catch (Exception ex)
        {
            return (false, $"Erreur lors de la suppression : {ex.Message}", null);
        }
    }

    public int RevokeUserSessions(string username)
    {
        if (string.IsNullOrWhiteSpace(username)) return 0;
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE panel_sessions SET revoked = 1 WHERE username = $u COLLATE NOCASE AND revoked = 0;";
            cmd.Parameters.AddWithValue("$u", username.Trim());
            return cmd.ExecuteNonQuery();
        }
        catch
        {
            return 0;
        }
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
