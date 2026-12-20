using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Linux_Monitor_API.Services.Auth;

public class AuthStoredConfig
{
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

    private readonly object _lock = new();
    private readonly string _configPath;
    private AuthStoredConfig _config;
    private readonly ConcurrentDictionary<string, (int Count, DateTimeOffset LockedUntil)> _attempts = new();

    public AuthService()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        TrySetRestrictiveDirPermissions(dataDir);

        _configPath = Path.Combine(dataDir, "auth.json");
        _config = LoadConfig();
    }

    public bool IsEnabled
    {
        get { lock (_lock) return _config.Enabled; }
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
        if (_attempts.TryGetValue(clientIp, out var entry) && entry.LockedUntil > DateTimeOffset.UtcNow)
        {
            var secs = (int)Math.Ceiling((entry.LockedUntil - DateTimeOffset.UtcNow).TotalSeconds);
            return (true, Math.Max(1, secs));
        }
        return (false, 0);
    }

    public (bool Ok, string Message, string? Token) UpdateConfig(AuthConfigUpdateRequest req)
    {
        var username = string.IsNullOrWhiteSpace(req.Username) ? Username : req.Username.Trim();
        if (username.Length < 2 || username.Length > 64)
            return (false, "Le nom d'utilisateur doit contenir entre 2 et 64 caractères.", null);

        var hasNewPassword = !string.IsNullOrEmpty(req.Password);
        if (hasNewPassword && req.Password!.Length < 8)
            return (false, "Le mot de passe doit contenir au moins 8 caractères.", null);

        lock (_lock)
        {
            if (req.Enabled && !hasNewPassword && string.IsNullOrEmpty(_config.PasswordHash))
                return (false, "Veuillez définir un mot de passe (8 caractères minimum) pour activer la page de connexion.", null);

            _config.Enabled = req.Enabled;
            _config.Username = username;

            if (hasNewPassword)
            {
                var saltBytes = RandomNumberGenerator.GetBytes(16);
                _config.PasswordSalt = Convert.ToBase64String(saltBytes);
                _config.PasswordHash = HashPassword(req.Password!, saltBytes);
                _config.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            }
            else if (string.IsNullOrEmpty(_config.SessionSecret))
            {
                _config.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            }

            SaveConfig(_config);
            var token = _config.Enabled ? IssueTokenLocked(_config.Username) : null;
            return (true, _config.Enabled ? "Page de connexion activée." : "Page de connexion désactivée.", token);
        }
    }

    public (bool Ok, bool RateLimited, string Message, string? Token) Authenticate(
        string username,
        string password,
        string clientIp)
    {
        var (locked, remaining) = CheckRateLimit(clientIp);
        if (locked)
        {
            return (false, true, $"Trop de tentatives échouées. Réessayez dans {remaining}s.", null);
        }

        lock (_lock)
        {
            if (!_config.Enabled)
                return (true, false, "Authentification désactivée.", null);

            var validUser = string.Equals(username.Trim(), _config.Username, StringComparison.Ordinal);
            var validPass = false;

            if (!string.IsNullOrEmpty(_config.PasswordHash) && !string.IsNullOrEmpty(_config.PasswordSalt))
            {
                var saltBytes = Convert.FromBase64String(_config.PasswordSalt);
                var candidateHash = HashPassword(password, saltBytes);
                var expectedBytes = Convert.FromBase64String(_config.PasswordHash);
                var actualBytes = Convert.FromBase64String(candidateHash);
                validPass = CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
            }

            if (!validUser || !validPass)
            {
                RecordFailedAttempt(clientIp);
                return (false, false, "Identifiant ou mot de passe incorrect.", null);
            }

            _attempts.TryRemove(clientIp, out _);
            var token = IssueTokenLocked(_config.Username);
            return (true, false, "Connexion réussie.", token);
        }
    }

    private void RecordFailedAttempt(string clientIp)
    {
        _attempts.AddOrUpdate(
            clientIp,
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
        if (!IsEnabled) return true;

        string? token = null;

        if (context.Request.Cookies.TryGetValue(SessionCookieName, out var cookieToken) &&
            !string.IsNullOrWhiteSpace(cookieToken))
        {
            token = cookieToken;
        }
        else if (context.Request.Headers.TryGetValue("Authorization", out var authHeader))
        {
            var raw = authHeader.ToString();
            if (raw.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                token = raw[7..].Trim();
        }
        else if (context.WebSockets.IsWebSocketRequest &&
                 context.Request.Query.TryGetValue("token", out var qToken))
        {
            token = qToken.ToString();
        }

        return !string.IsNullOrWhiteSpace(token) && ValidateToken(token);
    }

    public bool ValidateToken(string token)
    {
        try
        {
            var parts = token.Split('.');
            if (parts.Length != 2) return false;

            var payloadBytes = Base64UrlDecode(parts[0]);
            var sigBytes = Base64UrlDecode(parts[1]);

            string secret;
            string expectedUser;
            lock (_lock)
            {
                secret = _config.SessionSecret;
                expectedUser = _config.Username;
            }

            if (string.IsNullOrEmpty(secret)) return false;

            using var hmac = new HMACSHA256(Convert.FromBase64String(secret));
            var computed = hmac.ComputeHash(payloadBytes);
            if (!CryptographicOperations.FixedTimeEquals(computed, sigBytes))
                return false;

            var payload = Encoding.UTF8.GetString(payloadBytes);
            var sep = payload.LastIndexOf('|');
            if (sep <= 0) return false;

            var user = payload[..sep];
            if (!long.TryParse(payload[(sep + 1)..], out var expUnix)) return false;
            if (!string.Equals(user, expectedUser, StringComparison.Ordinal)) return false;

            return DateTimeOffset.UtcNow.ToUnixTimeSeconds() < expUnix;
        }
        catch
        {
            return false;
        }
    }

    public void SetSessionCookie(HttpContext context, string token)
    {
        var isHttps = context.Request.IsHttps ||
                      string.Equals(context.Request.Headers["X-Forwarded-Proto"], "https", StringComparison.OrdinalIgnoreCase);

        context.Response.Cookies.Append(SessionCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = isHttps,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = TimeSpan.FromDays(7)
        });
    }

    public void ClearSessionCookie(HttpContext context)
    {
        context.Response.Cookies.Delete(SessionCookieName, new CookieOptions { Path = "/" });
    }

    private string IssueTokenLocked(string username)
    {
        if (string.IsNullOrEmpty(_config.SessionSecret))
            _config.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var exp = DateTimeOffset.UtcNow.AddDays(7).ToUnixTimeSeconds();
        var payloadBytes = Encoding.UTF8.GetBytes($"{username}|{exp}");
        using var hmac = new HMACSHA256(Convert.FromBase64String(_config.SessionSecret));
        var sigBytes = hmac.ComputeHash(payloadBytes);

        return $"{Base64UrlEncode(payloadBytes)}.{Base64UrlEncode(sigBytes)}";
    }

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

    private AuthStoredConfig LoadConfig()
    {
        try
        {
            if (File.Exists(_configPath))
            {
                TrySetRestrictiveFilePermissions(_configPath);
                var parsed = JsonSerializer.Deserialize<AuthStoredConfig>(File.ReadAllText(_configPath), JsonOptions);
                if (parsed != null)
                {
                    if (string.IsNullOrEmpty(parsed.SessionSecret))
                        parsed.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                    return parsed;
                }
            }
        }
        catch { }

        return new AuthStoredConfig
        {
            Enabled = false,
            Username = "admin",
            SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
        };
    }

    private void SaveConfig(AuthStoredConfig config)
    {
        try
        {
            File.WriteAllText(_configPath, JsonSerializer.Serialize(config, JsonOptions));
            TrySetRestrictiveFilePermissions(_configPath);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to save auth config: {ex.Message}");
        }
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
