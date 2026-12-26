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

public class SetupUnlockForm
{
    public string? Code { get; set; }
    public string? Username { get; set; }
    public string? Password { get; set; }
    public string? PasswordConfirm { get; set; }
}

/// <summary>
/// Assistant de première configuration STRICTEMENT à usage unique :
/// dès qu'un mot de passe existe, tous les endpoints d'écriture retournent
/// 404 Not Found afin qu'aucune configuration ne puisse jamais être écrasée.
/// Avant cela, ils exigent le code d'installation (SetupCodeService).
/// </summary>
[ApiController]
[Route("api/setup")]
public class SetupController : ControllerBase
{
    private readonly SetupService _setup;
    private readonly SetupCodeService _setupCode;
    private readonly AuthService _auth;
    private readonly DiscordAlertService _alerts;
    private readonly ModulesService _modules;
    private readonly InformationServices _info;
    private readonly AuditService _audit;
    private readonly VersionService _version;

    public SetupController(
        SetupService setup,
        SetupCodeService setupCode,
        AuthService auth,
        DiscordAlertService alerts,
        ModulesService modules,
        InformationServices info,
        AuditService audit,
        VersionService version)
    {
        _setup = setup;
        _setupCode = setupCode;
        _auth = auth;
        _alerts = alerts;
        _modules = modules;
        _info = info;
        _audit = audit;
        _version = version;
    }

    private bool IsSetupStillOpen() => !_setup.IsCompleted && !_auth.IsEnabled;

    [HttpGet("status")]
    public async Task<IActionResult> GetStatus()
    {
        // Une fois configuré, on ne renvoie rien d'autre que completed: true
        if (!IsSetupStillOpen())
        {
            return Ok(new { completed = true });
        }

        // Rien sur le serveur tant que le code d'installation n'a pas été saisi
        if (!_setupCode.IsUnlocked(HttpContext))
            return Ok(new { completed = false });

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
            completed = false,
            hostname,
            os,
            kernel,
            apiVersion = _version.ApiVersion,
            sshMonitorInstalled = sshInstalled
        });
    }

    /// <summary>
    /// Formulaire de SetupGatePage. Nouvelle installation : ouvre l'assistant.
    /// Panel déjà configuré mais sans mot de passe : crée directement le compte.
    /// </summary>
    [HttpPost("unlock")]
    public async Task<IActionResult> Unlock([FromForm] SetupUnlockForm form)
    {
        if (_auth.IsEnabled)
            return NotFound();

        var ip = AuditService.GetClientIp(HttpContext);
        var (locked, remaining) = _auth.CheckRateLimit(ip);
        if (locked)
            return await GatePage(StatusCodes.Status429TooManyRequests, $"Trop de tentatives échouées. Réessayez dans {remaining}s.");

        if (!_setupCode.Matches(form.Code))
        {
            _auth.RecordFailedAttempt(ip);
            _audit.Log("auth", "warn", "setup_code_failed", "setup-wizard", ip, "Code d'installation incorrect.", success: false);
            return await GatePage(StatusCodes.Status403Forbidden, "Code d'installation incorrect.");
        }

        if (!_setup.IsCompleted)
        {
            _setupCode.Unlock(HttpContext);
            return LocalRedirect("/");
        }

        if (form.Password != form.PasswordConfirm)
            return await GatePage(StatusCodes.Status400BadRequest, "Les mots de passe ne correspondent pas.");

        var (ok, message, token) = _auth.UpdateConfig(new AuthConfigUpdateRequest
        {
            Enabled = true,
            Username = form.Username,
            Password = form.Password
        }, ip, HttpContext.Request.Headers.UserAgent.ToString());
        if (!ok)
            return await GatePage(StatusCodes.Status400BadRequest, message);

        _auth.SetSessionCookie(HttpContext, token!);
        _setupCode.Discard();
        _audit.Log("auth", "info", "password_created", _auth.Username, ip,
            "Mot de passe administrateur créé avec le code d'installation.", success: true);
        return LocalRedirect("/");

        async Task<IActionResult> GatePage(int statusCode, string error)
        {
            await SetupGatePage.WriteAsync(HttpContext, _setupCode, _setup.IsCompleted, statusCode, error, form.Username);
            return new EmptyResult();
        }
    }

    /// <summary>Après un code refusé, l'adresse affichée est celle-ci : la recharger doit ramener au formulaire.</summary>
    [HttpGet("unlock")]
    public IActionResult UnlockPage() => LocalRedirect("/");

    [HttpPost("test-webhook")]
    public async Task<IActionResult> TestWebhook([FromBody] TestWebhookRequest req)
    {
        if (!IsSetupStillOpen())
            return NotFound();

        var (ok, message) = await _alerts.SendTestEmbedAsync(req.DiscordWebhookUrl);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("complete")]
    public IActionResult Complete([FromBody] SetupCompleteRequest req)
    {
        // Verrou définitif : une fois le setup terminé, l'endpoint n'existe plus (404)
        if (!IsSetupStillOpen())
            return NotFound();

        var ip = AuditService.GetClientIp(HttpContext);

        // 1. Pré-validation de la config Discord / alertes avant toute écriture
        if (req.Discord != null)
        {
            var url = (req.Discord.WebhookUrl ?? "").Trim();
            if (!string.IsNullOrEmpty(url) && !DiscordAlertService.IsValidDiscordWebhookUrl(url))
                return BadRequest(new { ok = false, message = "URL de webhook Discord invalide." });

            if (!string.IsNullOrWhiteSpace(req.Discord.DailyDigestTimeZone) &&
                !DiscordAlertService.IsValidTimeZone(req.Discord.DailyDigestTimeZone.Trim()))
                return BadRequest(new { ok = false, message = "Fuseau horaire invalide." });
        }

        // 2. Compte administrateur : obligatoire, le panel reste bloqué sans lui
        var ua = HttpContext.Request.Headers.UserAgent.ToString();
        var (authOk, authMsg, issuedToken) = _auth.UpdateConfig(new AuthConfigUpdateRequest
        {
            Enabled = req.Auth?.Enabled ?? false,
            Username = req.Auth?.Username,
            Password = req.Auth?.Password
        }, ip, ua);

        if (!authOk)
            return BadRequest(new { ok = false, message = authMsg });

        _auth.SetSessionCookie(HttpContext, issuedToken!);
        _setupCode.Discard();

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
            $"Configuration initiale terminée et verrouillée (auth={_auth.IsEnabled}, discord={req.Discord?.Enabled ?? false}, commandes_sensibles={req.Discord?.SensitiveCommandsEnabled ?? true}, digest={req.Discord?.DailyDigestEnabled ?? false}, ssh_monitor={req.InstallSshMonitor}).",
            success: true);

        return Ok(new
        {
            ok = true,
            message = "Configuration initiale enregistrée et verrouillée.",
            token = issuedToken,
            authEnabled = _auth.IsEnabled,
            username = _auth.Username,
            moduleMessage = moduleMsg
        });
    }

    /// <summary>Conservé pour les Dashboards déjà installés, dont l'assistant propose encore de passer cette étape.</summary>
    [HttpPost("skip")]
    public IActionResult Skip()
    {
        if (!IsSetupStillOpen())
            return NotFound();

        return BadRequest(new { ok = false, message = "Un mot de passe est obligatoire : l'assistant ne peut pas être ignoré." });
    }
}
