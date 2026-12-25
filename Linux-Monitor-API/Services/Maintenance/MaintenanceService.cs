namespace Linux_Monitor_API.Services.Maintenance;

public sealed class MaintenanceService
{
    private readonly string _enabledFile;
    private readonly string? _pagePath;

    public MaintenanceService()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        _enabledFile = Path.Combine(dataDir, "maintenance.enabled");

        var frontendDist = Environment.GetEnvironmentVariable("FRONTEND_DIST_PATH");
        if (string.IsNullOrWhiteSpace(frontendDist))
            frontendDist = Path.Combine(AppContext.BaseDirectory, "wwwroot");

        var pagePath = Path.Combine(frontendDist, "maintenance.html");
        _pagePath = File.Exists(pagePath) ? pagePath : null;
    }

    public bool IsEnabled => File.Exists(_enabledFile);

    public string? PagePath => _pagePath;
}
