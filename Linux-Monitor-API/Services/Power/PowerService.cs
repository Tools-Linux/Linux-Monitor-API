using System.Diagnostics;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;

namespace Linux_Monitor_API.Services.Power;

public class PowerStatusSnapshot
{
    public bool RebootRequired { get; set; }
    public List<string> Packages { get; set; } = [];
    public bool CanPowerControl { get; set; }
    public bool AuthEnabled { get; set; }
    public bool PendingAction { get; set; }
    public string? PendingActionType { get; set; }
}

public class PowerActionRequest
{
    public string Password { get; set; } = "";
    public string Confirmation { get; set; } = "";
}

/// <summary>
/// Gestion sécurisée des actions d'alimentation (Reboot / Extinction) et détection
/// de /var/run/reboot-required (Debian/Ubuntu après mise à jour noyau / glibc).
/// </summary>
public class PowerService
{
    private const string RebootRequiredFlag = "/var/run/reboot-required";
    private const string RebootRequiredPkgs = "/var/run/reboot-required.pkgs";

    private readonly AuthService _auth;
    private readonly AuditService _audit;
    private readonly DiscordAlertService _alerts;
    private readonly object _lock = new();

    private bool _pendingAction;
    private string? _pendingActionType;

    public PowerService(AuthService auth, AuditService audit, DiscordAlertService alerts)
    {
        _auth = auth;
        _audit = audit;
        _alerts = alerts;
    }

    public PowerStatusSnapshot GetStatus()
    {
        var rebootRequired = File.Exists(RebootRequiredFlag);
        var pkgs = new List<string>();
        if (rebootRequired && File.Exists(RebootRequiredPkgs))
        {
            try
            {
                pkgs = File.ReadLines(RebootRequiredPkgs)
                    .Select(l => l.Trim())
                    .Where(l => !string.IsNullOrWhiteSpace(l))
                    .Distinct(StringComparer.Ordinal)
                    .Take(30)
                    .ToList();
            }
            catch { }
        }

        var canControl = FindPowerExecutable("reboot") != null;

        lock (_lock)
        {
            return new PowerStatusSnapshot
            {
                RebootRequired = rebootRequired,
                Packages = pkgs,
                CanPowerControl = canControl,
                AuthEnabled = _auth.IsEnabled,
                PendingAction = _pendingAction,
                PendingActionType = _pendingActionType
            };
        }
    }

    public async Task<(bool Ok, int StatusCode, string Message)> ExecutePowerActionAsync(
        string action,
        string password,
        string confirmation,
        string actor,
        string ip)
    {
        var isShutdown = action.Equals("shutdown", StringComparison.OrdinalIgnoreCase);
        var expectedConfirm = isShutdown ? "SHUTDOWN" : "REBOOT";
        var label = isShutdown ? "Extinction" : "Redémarrage";

        // 1. Page de connexion obligatoire
        if (!_auth.IsEnabled)
        {
            _audit.Log("system", "warn", $"power_{action}_blocked", actor, ip,
                $"{label} bloqué : la page de connexion doit être activée.", success: false);
            return (false, 403, "Sécurité : activez d'abord la page de connexion dans Paramètres avant d'utiliser les actions d'alimentation.");
        }

        // 2. Confirmation explicite (REBOOT ou SHUTDOWN)
        if (!string.Equals((confirmation ?? "").Trim(), expectedConfirm, StringComparison.Ordinal))
        {
            return (false, 400, $"Confirmation invalide : saisissez exactement « {expectedConfirm} ».");
        }

        // 3. Re-vérification du mot de passe admin (PBKDF2 constant-time + anti-brute-force)
        var (pwdOk, rateLimited, pwdMsg) = _auth.VerifyAdminPassword(password ?? "", ip);
        if (rateLimited)
        {
            _audit.Log("system", "critical", $"power_{action}_rate_limited", actor, ip,
                $"{label} bloqué par anti-brute-force.", success: false);
            return (false, 429, pwdMsg);
        }

        if (!pwdOk)
        {
            _audit.Log("system", "warn", $"power_{action}_denied", actor, ip,
                $"{label} refusé : mot de passe administrateur incorrect.", success: false);
            return (false, 401, pwdMsg);
        }

        // 4. Vérifier l'exécutable système disponible (systemctl ou /sbin/reboot|/sbin/poweroff)
        var cmdSpec = ResolvePowerCommand(isShutdown);
        if (cmdSpec == null)
        {
            return (false, 400, "Commande d'alimentation indisponible dans cet environnement (ex: conteneur sans systemd).");
        }

        lock (_lock)
        {
            if (_pendingAction)
                return (false, 409, $"Une action d'alimentation ({_pendingActionType}) est déjà programmée.");

            _pendingAction = true;
            _pendingActionType = action;
        }

        // 5. Audit + notification Discord immédiate AVANT l'extinction/redémarrage
        _audit.Log("system", "critical", isShutdown ? "system_shutdown" : "system_reboot", actor, ip,
            $"{label} du serveur déclenché après vérification du mot de passe administrateur.", success: true);

        try
        {
            await _alerts.SendPowerActionEmbedAsync(action, actor, ip);
        }
        catch { }

        // 6. Exécution différée de 3 secondes pour laisser la réponse HTTP 200 arriver au client
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(3));
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = cmdSpec.Value.FileName,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                foreach (var arg in cmdSpec.Value.Args)
                    psi.ArgumentList.Add(arg);

                using var proc = Process.Start(psi);
                if (proc != null)
                    await proc.WaitForExitAsync();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Power action failed: {ex.Message}");
            }
            finally
            {
                lock (_lock)
                {
                    _pendingAction = false;
                    _pendingActionType = null;
                }
            }
        });

        return (true, 200, isShutdown
            ? "Extinction du serveur lancée (exécution dans 3 secondes)."
            : "Redémarrage du serveur lancé (exécution dans 3 secondes).");
    }

    private static (string FileName, string[] Args)? ResolvePowerCommand(bool isShutdown)
    {
        var hasSystemd = Directory.Exists("/run/systemd/system");
        if (hasSystemd)
        {
            var systemctl = FindExecutable("systemctl");
            if (systemctl != null)
                return (systemctl, [isShutdown ? "poweroff" : "reboot"]);
        }

        var bin = FindPowerExecutable(isShutdown ? "poweroff" : "reboot");
        if (bin != null)
            return (bin, []);

        return null;
    }

    private static string? FindPowerExecutable(string name)
    {
        if (Directory.Exists("/run/systemd/system") && FindExecutable("systemctl") != null)
            return FindExecutable("systemctl");
        return FindExecutable(name);
    }

    private static string? FindExecutable(string name)
    {
        string[] dirs = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
        foreach (var d in dirs)
        {
            var full = Path.Combine(d, name);
            if (File.Exists(full)) return full;
        }
        return null;
    }
}
