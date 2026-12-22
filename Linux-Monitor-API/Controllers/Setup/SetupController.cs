using Linux_Monitor_API.Models.Alerts;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Information;
using Linux_Monitor_API.Services.Modules;
using Linux_Monitor_API.Services.Setup;
using Linux_Monitor_API.Services.Version;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Setup;

public class SetupAuthPayload
{
    public bool Enabled { get; set; }
    public string? Username { get; set; }
    public string? Password { get; set; }
}

public class SetupDiscordPayload
{
    public bool Enabled { get; set; }
    public string? WebhookUrl { get; set; }
    public int CooldownMinutes { get; set; } = 5;
    public AlertThresholds? Thresholds { get; set; }
    public bool SensitiveCommandsEnabled { get; set; } = true;
    public bool MonitorAllAccounts { get; set; } = true;
    public List<string>? Accounts { get; set; }
    public bool DailyDigestEnabled { get; set; }
    public string? DailyDigestTimeZone { get; set; }
    public int DailyDigestHour { get; set; } = 8;
    public int DailyDigestMinute { get; set; } = 0;
}

public class SetupCompleteRequest
{
    public SetupAuthPayload? Auth { get; set; }
    public SetupDiscordPayload? Discord { get; set; }
    public bool InstallSshMonitor { get; set; }
}

[ApiController]
[Route("api/setup")]
public class SetupController : ControllerBase
{
    private readonly SetupService _setup;
    private readonly AuthService _auth;
    private readonly DiscordAlertService _alerts;
    private readonly ModulesService _modules;
    private readonly InformationServices _info;
    private readonly AuditService _audit;
    private readonly VersionService _version;

    public SetupController(
        SetupService setup,
        AuthService auth,
        DiscordAlertService alerts,
        ModulesService modules,
        InformationServices info,
        AuditService audit,
        VersionService version)
    {
        _setup = setup;
        _auth = auth;
        _alerts = alerts;
        _modules = modules;
        _info = info;
        _audit = audit;
        _version = version;
    }

    [HttpGet("status")]
    public async Task<IActionResult> GetStatus()
    {
        var state = _setup.GetState();
        var alertCfg = _alerts.GetConfig();
        var sshInstalled = System.IO.File.Exists("/opt/ssh-monitor/SSHMonitor") ||
                           System.IO.File.Exists("/opt/ssh-monitor/config.json");

        string hostname = Environment.MachineName;
        string os = "";
        string kernel = "";
        try
        {
            var infoObj = await _info.Get();
            hostname = infoObj.GetType().GetProperty("hostname")?.GetValue(infoObj)?.ToString() ?? hostname;
            os = infoObj.GetType().GetProperty("os")?.GetValue(infoObj)?.ToString() ?? "";
            kernel = infoObj.GetType().GetProperty("kernel")?.GetValue(infoObj)?.ToString() ?? "";
        }
        catch { }

        return Ok(new
        {
            completed = state.Completed,
            skipped = state.Skipped,
            completedAt = state.CompletedAt,
            hostname,
            os,
            kernel,
            apiVersion = _version.ApiVersion,
            authEnabled = _auth.IsEnabled,
            hasPassword = _auth.HasPassword,
            hasWebhook = DiscordAlertService.IsValidDiscordWebhookUrl(alertCfg.DiscordWebhookUrl),
            sshMonitorInstalled = sshInstalled
        });
    }

    [HttpPost("test-webhook")]
    public async Task<IActionResult> TestWebhook([FromBody] TestWebhookRequest req)
    {
        if (!IsSetupRequestAuthorized())
            return Unauthorized(new { ok = false, message = "Authentification requise." });

        var (ok, message) = await _alerts.SendTestEmbedAsync(req.DiscordWebhookUrl);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("complete")]
    public IActionResult Complete([FromBody] SetupCompleteRequest req)
    {
        if (!IsSetupRequestAuthorized())
            return Unauthorized(new { ok = false, message = "Authentification requise pour modifier la configuration." });

        var ip = AuditService.GetClientIp(HttpContext);

        // 1. Pré-validation de la config Discord / alertes avant toute écriture
        if (req.Discord != null)
        {
            var url = (req.Discord.WebhookUrl ?? "").Trim();
            if (!string.IsNullOrEmpty(url) && !DiscordAlertService.IsValidDiscordWebhookUrl(url))
                return BadRequest(new { ok = false, message = "URL de webhook Discord invalide." });
        }

        // 2. Configuration Authentification / Page de connexion
        string? issuedToken = null;
        if (req.Auth != null)
        {
            var (authOk, authMsg, token) = _auth.UpdateConfig(new AuthConfigUpdateRequest
            {
                Enabled = req.Auth.Enabled,
                Username = req.Auth.Username,
                Password = req.Auth.Password
            });

            if (!authOk)
                return BadRequest(new { ok = false, message = authMsg });

            issuedToken = token;
            if (!string.IsNullOrEmpty(token))
                _auth.SetSessionCookie(HttpContext, token);
            else if (!req.Auth.Enabled)
                _auth.ClearSessionCookie(HttpContext);
        }

        // 3. Configuration Alertes Discord + Commandes sensibles + Daily Digest
        if (req.Discord != null)
        {
            var current = _alerts.GetConfig();
            var nextUrl = req.Discord.WebhookUrl != null ? req.Discord.WebhookUrl.Trim() : current.DiscordWebhookUrl;

            var merged = new AlertConfig
            {
                Enabled = req.Discord.Enabled,
                DiscordWebhookUrl = nextUrl,
                CooldownMinutes = req.Discord.CooldownMinutes > 0 ? req.Discord.CooldownMinutes : current.CooldownMinutes,
                Thresholds = req.Discord.Thresholds ?? current.Thresholds,
                SensitiveCommands = new SensitiveCommandsConfig
                {
                    Enabled = req.Discord.SensitiveCommandsEnabled,
                    MonitorAllAccounts = req.Discord.MonitorAllAccounts,
                    Accounts = req.Discord.Accounts ?? current.SensitiveCommands.Accounts,
                    Rules = current.SensitiveCommands.Rules
                },
                DailyDigest = new DailyDigestConfig
                {
                    Enabled = req.Discord.DailyDigestEnabled,
                    TimeZone = string.IsNullOrWhiteSpace(req.Discord.DailyDigestTimeZone)
                        ? current.DailyDigest.TimeZone
                        : req.Discord.DailyDigestTimeZone.Trim(),
                    Hour = req.Discord.DailyDigestHour,
                    Minute = req.Discord.DailyDigestMinute,
                    LastSentDate = current.DailyDigest.LastSentDate
                }
            };

            var (alertOk, alertMsg, _) = _alerts.UpdateConfig(merged);
            if (!alertOk)
                return BadRequest(new { ok = false, message = alertMsg });
        }

        // 4. Installation optionnelle du module SSH-Monitor
        string? moduleMsg = null;
        if (req.InstallSshMonitor)
        {
            var alreadyInstalled = System.IO.File.Exists("/opt/ssh-monitor/SSHMonitor") ||
                                   System.IO.File.Exists("/opt/ssh-monitor/config.json");
            if (!alreadyInstalled)
            {
                var (_, msg) = _modules.TriggerInstallOrUpdate(isUpdate: false);
                moduleMsg = msg;
            }
        }

        _setup.MarkCompleted(skipped: false);

        var actor = _auth.IsEnabled ? _auth.Username : "setup-wizard";
        _audit.Log("system", "info", "setup_completed", actor, ip,
            $"Assistant de configuration terminé (auth={_auth.IsEnabled}, discord={req.Discord?.Enabled ?? false}, commandes_sensibles={req.Discord?.SensitiveCommandsEnabled ?? true}, digest={req.Discord?.DailyDigestEnabled ?? false}, ssh_monitor_install={req.InstallSshMonitor}).",
            success: true);

        return Ok(new
        {
            ok = true,
            message = "Configuration initiale enregistrée avec succès !",
            token = issuedToken,
            authEnabled = _auth.IsEnabled,
            username = _auth.Username,
            moduleMessage = moduleMsg
        });
    }

    [HttpPost("skip")]
    public IActionResult Skip()
    {
        if (!IsSetupRequestAuthorized())
            return Unauthorized(new { ok = false, message = "Authentification requise." });

        _setup.MarkCompleted(skipped: true);
        _audit.Log("system", "info", "setup_skipped",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            "Assistant de première configuration ignoré.", success: true);

        return Ok(new { ok = true, message = "Assistant ignoré." });
    }

    [HttpPost("reset")]
    public IActionResult Reset()
    {
        // Strictement protégé par session si auth activée
        if (_auth.IsEnabled && !_auth.ValidateRequest(HttpContext))
            return Unauthorized(new { ok = false, message = "Authentification requise." });

        _setup.Reset();
        _audit.Log("system", "warn", "setup_reset",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            "Assistant de configuration réinitialisé.", success: true);

        return Ok(new { ok = true, message = "Assistant de configuration réinitialisé." });
    }

    private bool IsSetupRequestAuthorized()
    {
        // Premier démarrage non protégé -> autorisé sans session
        if (!_setup.IsCompleted && !_auth.IsEnabled)
            return true;

        // Une fois configuré ou protégé -> session valide obligatoire
        return !_auth.IsEnabled || _auth.ValidateRequest(HttpContext);
    }
}
