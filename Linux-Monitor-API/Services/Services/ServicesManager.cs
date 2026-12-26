using System.Diagnostics;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Services;

namespace Linux_Monitor_API.Services.Services;

public class ServicesManager
{
    private static readonly Regex SafeUnitName = new(@"\A[a-zA-Z0-9][a-zA-Z0-9@._:-]*\z", RegexOptions.Compiled);

    // Lancer ces services éteint, redémarre ou met en veille la machine. Ces actions sont réservées à
    // PowerService, qui exige le mot de passe administrateur et une confirmation.
    private static readonly Regex PowerUnitName = new(
        @"\Asystemd-(poweroff|reboot|halt|kexec|soft-reboot|exit|suspend|hibernate|hybrid-sleep|suspend-then-hibernate)\.service\z",
        RegexOptions.Compiled);

    private static readonly HashSet<string> AllowedActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "start", "stop", "restart", "reload"
    };

    public async Task<ServicesSnapshot> GetServicesSnapshotAsync()
    {
        var systemdServices = await TryGetSystemdServicesAsync();
        if (systemdServices != null)
        {
            return BuildSnapshot("systemd", true, systemdServices);
        }

        var sysvServices = await TryGetSysvServicesAsync();
        return BuildSnapshot("sysv", false, sysvServices);
    }

    public async Task<List<ServiceItem>> GetServices()
    {
        var snapshot = await GetServicesSnapshotAsync();
        return snapshot.List;
    }

    public async Task<(bool Ok, string Message)> ControlServiceAsync(string name, string action)
    {
        if (string.IsNullOrWhiteSpace(name) || !SafeUnitName.IsMatch(name))
            return (false, "Nom de service invalide.");

        if (!AllowedActions.Contains(action))
            return (false, "Action non autorisée (start, stop, restart, reload).");

        // Toujours un .service : sinon systemctl accepterait aussi reboot.target ou poweroff.target
        var unit = name.EndsWith(".service", StringComparison.Ordinal) ? name : $"{name}.service";

        var systemdAvailable = await TryGetSystemdServicesAsync() != null;
        if (!systemdAvailable)
            return (false, "Contrôle systemd indisponible dans cet environnement (conteneur sans PID 1 systemd).");

        try
        {
            if (await ChangesPowerStateAsync(unit))
                return (false, "Ce service éteint, redémarre ou met en veille la machine : utilisez les actions d'alimentation du panel.");

            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "systemctl",
                ArgumentList = { action.ToLowerInvariant(), unit },
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            });

            if (process == null)
                return (false, "Impossible de lancer systemctl.");

            var stderr = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            return process.ExitCode == 0
                ? (true, $"Action '{action}' exécutée sur {name}.")
                : (false, string.IsNullOrWhiteSpace(stderr) ? $"Échec systemctl (code {process.ExitCode})." : stderr.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>
    /// SuccessAction est ce que systemd fait quand le service se termine (none, reboot, poweroff-force…).
    /// La lire couvre aussi les services dont le nom n'a rien d'évident, comme system-update-cleanup.
    /// </summary>
    private static async Task<bool> ChangesPowerStateAsync(string unit)
    {
        if (PowerUnitName.IsMatch(unit))
            return true;

        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = "systemctl",
            ArgumentList = { "show", "--property=SuccessAction", "--value", unit },
            RedirectStandardOutput = true,
            UseShellExecute = false
        }) ?? throw new InvalidOperationException("Impossible de lancer systemctl.");

        var successAction = (await process.StandardOutput.ReadToEndAsync()).Trim();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"Impossible de vérifier le service {unit}.");

        // Vide si systemd est trop ancien pour connaître SuccessAction
        return successAction is not ("" or "none");
    }

    private static ServicesSnapshot BuildSnapshot(string source, bool canControl, List<ServiceItem> items)
    {
        return new ServicesSnapshot
        {
            Source = source,
            CanControl = canControl,
            Total = items.Count,
            Active = items.Count(s => s.State == "active"),
            Inactive = items.Count(s => s.State == "inactive"),
            Failed = items.Count(s => s.State == "failed"),
            List = items
        };
    }

    private static async Task<List<ServiceItem>?> TryGetSystemdServicesAsync()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "systemctl",
                Arguments = "list-units --type=service --all --no-legend --no-pager --plain",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });

            if (process == null) return null;

            string output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();

            if (process.ExitCode != 0)
                return null;

            var services = new List<ServiceItem>();
            foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.TrimStart(' ', '●', '*');
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 4) continue;

                var unitName = parts[0];
                if (unitName == "*" || unitName == "●") continue;

                services.Add(new ServiceItem
                {
                    Name = unitName,
                    State = parts[2].ToLowerInvariant(),
                    Sub = parts[3].ToLowerInvariant(),
                    Description = parts.Length > 4 ? string.Join(' ', parts.Skip(4)) : ""
                });
            }

            return services;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<List<ServiceItem>> TryGetSysvServicesAsync()
    {
        var services = new List<ServiceItem>();
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "service",
                Arguments = "--status-all",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });

            if (process != null)
            {
                var stdout = await process.StandardOutput.ReadToEndAsync();
                var stderr = await process.StandardError.ReadToEndAsync();
                await process.WaitForExitAsync();

                var combined = stdout + "\n" + stderr;
                foreach (var line in combined.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var match = Regex.Match(line, @"\[\s*([+\-?])\s*\]\s+(\S+)");
                    if (!match.Success) continue;

                    var symbol = match.Groups[1].Value;
                    var name = match.Groups[2].Value;
                    var state = symbol == "+" ? "active" : "inactive";
                    var sub = symbol == "+" ? "running" : symbol == "-" ? "dead" : "unknown";

                    services.Add(new ServiceItem
                    {
                        Name = $"{name}.service",
                        State = state,
                        Sub = sub,
                        Description = $"Service init.d ({name})"
                    });
                }
            }
        }
        catch { }

        return services;
    }
}
