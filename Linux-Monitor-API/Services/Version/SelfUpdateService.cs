using System.Diagnostics;

namespace Linux_Monitor_API.Services.Version;

public class UpdateStatusSnapshot
{
    public bool CanWebUpdate { get; set; }
    public string State { get; set; } = "idle"; // idle | running | succeeded | failed
    public string Message { get; set; } = "";
    public string? StartedAt { get; set; }
    public string? FinishedAt { get; set; }
    public string LogTail { get; set; } = "";
}

public class SelfUpdateService
{
    private readonly object _lock = new();
    private readonly string _logPath;
    private readonly string _scriptPath;

    private string _state = "idle";
    private string _message = "";
    private DateTimeOffset? _startedAt;
    private DateTimeOffset? _finishedAt;

    public SelfUpdateService()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        _logPath = Path.Combine(dataDir, "update.log");

        // Strictly allow only a verified local install.sh path (never user input)
        var configured = Environment.GetEnvironmentVariable("INSTALL_SCRIPT_PATH");
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured))
            _scriptPath = Path.GetFullPath(configured);
        else
            _scriptPath = "/opt/linux-monitor/install.sh";
    }

    public bool CanWebUpdate => File.Exists(_scriptPath);

    public UpdateStatusSnapshot GetStatus()
    {
        lock (_lock)
        {
            return new UpdateStatusSnapshot
            {
                CanWebUpdate = CanWebUpdate,
                State = _state,
                Message = _message,
                StartedAt = _startedAt?.ToString("O"),
                FinishedAt = _finishedAt?.ToString("O"),
                LogTail = ReadLogTail()
            };
        }
    }

    public (bool Ok, string Message) TriggerUpdate()
    {
        if (!CanWebUpdate)
        {
            return (false,
                $"Mise à jour web indisponible dans cet environnement ({_scriptPath} introuvable). " +
                "Utilisez install.sh sur votre serveur Linux pour activer la mise à jour en 1 clic.");
        }

        lock (_lock)
        {
            if (_state == "running")
                return (false, "Une mise à jour est déjà en cours.");

            _state = "running";
            _startedAt = DateTimeOffset.UtcNow;
            _finishedAt = null;
            _message = "Mise à jour de l'API et du Panel vers la dernière release GitHub en cours...";
        }

        try
        {
            File.WriteAllText(_logPath, $"[{DateTimeOffset.UtcNow:O}] Démarrage de la mise à jour via {_scriptPath} --update\n");
        }
        catch { }

        _ = Task.Run(async () =>
        {
            try
            {
                // Prefer systemd-run so restarting linux-monitor.service won't kill the updater
                var useSystemdRun = File.Exists("/usr/bin/systemd-run") && Directory.Exists("/run/systemd/system");

                var psi = new ProcessStartInfo
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };

                if (useSystemdRun)
                {
                    psi.FileName = "/usr/bin/systemd-run";
                    psi.ArgumentList.Add("--unit=linux-monitor-web-updater");
                    psi.ArgumentList.Add("--collect");
                    psi.ArgumentList.Add("--wait");
                    psi.ArgumentList.Add("/bin/bash");
                    psi.ArgumentList.Add(_scriptPath);
                    psi.ArgumentList.Add("--update");
                }
                else
                {
                    psi.FileName = "/bin/bash";
                    psi.ArgumentList.Add(_scriptPath);
                    psi.ArgumentList.Add("--update");
                }

                using var proc = Process.Start(psi);
                if (proc == null)
                {
                    SetFinished("failed", "Impossible de démarrer le processus de mise à jour.");
                    return;
                }

                var outTask = proc.StandardOutput.ReadToEndAsync();
                var errTask = proc.StandardError.ReadToEndAsync();
                await proc.WaitForExitAsync();

                var combined = (await outTask) + "\n" + (await errTask);
                try { File.AppendAllText(_logPath, combined); } catch { }

                if (proc.ExitCode == 0)
                    SetFinished("succeeded", "Mise à jour terminée avec succès !");
                else
                    SetFinished("failed", $"La mise à jour a échoué (code {proc.ExitCode}).");
            }
            catch (Exception ex)
            {
                try { File.AppendAllText(_logPath, $"\nERROR: {ex.Message}\n"); } catch { }
                SetFinished("failed", $"Erreur pendant la mise à jour : {ex.Message}");
            }
        });

        return (true, "Mise à jour lancée ! Le serveur va redémarrer automatiquement une fois la compilation terminée.");
    }

    private void SetFinished(string state, string message)
    {
        lock (_lock)
        {
            _state = state;
            _message = message;
            _finishedAt = DateTimeOffset.UtcNow;
        }
    }

    private string ReadLogTail()
    {
        try
        {
            if (!File.Exists(_logPath)) return "";
            var lines = File.ReadLines(_logPath).TakeLast(25);
            return string.Join('\n', lines);
        }
        catch
        {
            return "";
        }
    }
}
