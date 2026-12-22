using System.Text.Json;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Auth;

namespace Linux_Monitor_API.Services.Setup;

public class SetupStoredState
{
    public bool Completed { get; set; }
    public bool Skipped { get; set; }
    public string? CompletedAt { get; set; }
}

/// <summary>
/// Gère l'état de l'assistant de première configuration ($DATA_DIR/setup.json, chmod 600).
/// </summary>
public class SetupService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly object _lock = new();
    private readonly string _statePath;
    private SetupStoredState _state;

    public SetupService(AuthService auth, DiscordAlertService alerts)
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        AuthService.TrySetRestrictiveDirPermissions(dataDir);

        _statePath = Path.Combine(dataDir, "setup.json");
        _state = LoadOrInferState(auth, alerts);
    }

    public bool IsCompleted
    {
        get { lock (_lock) return _state.Completed; }
    }

    public SetupStoredState GetState()
    {
        lock (_lock)
        {
            return new SetupStoredState
            {
                Completed = _state.Completed,
                Skipped = _state.Skipped,
                CompletedAt = _state.CompletedAt
            };
        }
    }

    public void MarkCompleted(bool skipped = false)
    {
        lock (_lock)
        {
            _state = new SetupStoredState
            {
                Completed = true,
                Skipped = skipped,
                CompletedAt = DateTimeOffset.UtcNow.ToString("O")
            };
            SaveState(_state);
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _state = new SetupStoredState
            {
                Completed = false,
                Skipped = false,
                CompletedAt = null
            };
            SaveState(_state);
        }
    }

    private SetupStoredState LoadOrInferState(AuthService auth, DiscordAlertService alerts)
    {
        try
        {
            if (File.Exists(_statePath))
            {
                AuthService.TrySetRestrictiveFilePermissions(_statePath);
                var parsed = JsonSerializer.Deserialize<SetupStoredState>(File.ReadAllText(_statePath), JsonOptions);
                if (parsed != null) return parsed;
            }
        }
        catch { }

        // Serveur déjà configuré avant l'ajout du wizard -> ne pas réouvrir le setup sans auth
        var alertCfg = alerts.GetConfig();
        var alreadyConfigured = auth.IsEnabled ||
                                auth.HasPassword ||
                                !string.IsNullOrWhiteSpace(alertCfg.DiscordWebhookUrl);

        if (alreadyConfigured)
        {
            var inferred = new SetupStoredState
            {
                Completed = true,
                Skipped = false,
                CompletedAt = DateTimeOffset.UtcNow.ToString("O")
            };
            SaveState(inferred);
            return inferred;
        }

        return new SetupStoredState { Completed = false };
    }

    private void SaveState(SetupStoredState state)
    {
        try
        {
            File.WriteAllText(_statePath, JsonSerializer.Serialize(state, JsonOptions));
            AuthService.TrySetRestrictiveFilePermissions(_statePath);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to save setup state: {ex.Message}");
        }
    }
}
