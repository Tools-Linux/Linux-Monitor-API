using System.Security.Cryptography;
using System.Text;
using Linux_Monitor_API.Services.Auth;

namespace Linux_Monitor_API.Services.Setup;

/// <summary>
/// Code d'installation à usage unique ($DATA_DIR/setup-code, chmod 600).
/// Tant qu'aucun mot de passe n'existe, lui seul ouvre l'assistant : il faut donc avoir accès
/// au serveur pour configurer le panel, et pas seulement au réseau.
/// </summary>
public sealed class SetupCodeService
{
    private const string CookieName = "lm_setup";
    private const string Alphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ"; // sans 0/O, 1/I/L ni U
    private const int CodeLength = 12;

    private readonly object _lock = new();
    private readonly string _filePath;

    public SetupCodeService()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        _filePath = Path.Combine(dataDir, "setup-code");
    }

    /// <summary>Commande à lancer sur le serveur pour afficher le code.</summary>
    public string ShowCommand => $"{(OperatingSystem.IsWindows() ? "type" : "sudo cat")} \"{_filePath}\"";

    /// <summary>Relit toujours le fichier : c'est lui que l'administrateur affiche sur le serveur.</summary>
    public string GetOrCreate()
    {
        lock (_lock)
        {
            if (File.Exists(_filePath))
            {
                var existing = Normalize(File.ReadAllText(_filePath));
                if (existing.Length == CodeLength)
                    return existing;
            }

            var code = RandomNumberGenerator.GetString(Alphabet, CodeLength);
            AuthService.WritePrivateFile(_filePath, $"{code[..4]}-{code[4..8]}-{code[8..]}\n");
            return code;
        }
    }

    public bool Matches(string? input) => FixedTimeEquals(Normalize(input), GetOrCreate());

    public bool IsUnlocked(HttpContext context) =>
        context.Request.Cookies.TryGetValue(CookieName, out var cookie) &&
        FixedTimeEquals(cookie, CookieValue(GetOrCreate()));

    public void Unlock(HttpContext context) =>
        context.Response.Cookies.Append(CookieName, CookieValue(GetOrCreate()),
            AuthService.PrivateCookieOptions(context, TimeSpan.FromHours(1)));

    /// <summary>À appeler dès qu'un mot de passe existe : le code ne doit plus pouvoir resservir.</summary>
    public void Discard()
    {
        lock (_lock)
        {
            try
            {
                File.Delete(_filePath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Impossible de supprimer {_filePath} : {ex.Message}");
            }
        }
    }

    private static string CookieValue(string code) =>
        Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(code), Encoding.UTF8.GetBytes(CookieName)));

    /// <summary>Accepte le code avec ou sans tirets, espaces et majuscules.</summary>
    private static string Normalize(string? input) =>
        new((input ?? "").Where(char.IsLetterOrDigit).Select(char.ToUpperInvariant).ToArray());

    private static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}
