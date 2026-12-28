using Linux_Monitor_API.Models.Alerts;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Alerts;

[ApiController]
[Route("api/alerts")]
public class AlertsController : ControllerBase
{
    private readonly DiscordAlertService _alertService;
    private readonly AuditService _audit;
    private readonly AuthService _auth;

    public AlertsController(DiscordAlertService alertService, AuditService audit, AuthService auth)
    {
        _alertService = alertService;
        _audit = audit;
        _auth = auth;
    }

    [HttpGet("config")]
    public IActionResult GetConfig()
    {
        return Ok(_alertService.GetConfig());
    }

    [HttpPut("config")]
    public IActionResult UpdateConfig([FromBody] AlertConfig config)
    {
        var (ok, message, saved) = _alertService.UpdateConfig(config);
        _audit.Log("alerts", ok ? "info" : "warn", "alerts_config_update",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Alertes Discord {(saved.Enabled ? "actives" : "inactives")}, commandes sensibles {(saved.SensitiveCommands.Enabled ? "actives" : "inactives")} ({saved.SensitiveCommands.Rules.Count} règles), rapport quotidien {(saved.DailyDigest.Enabled ? $"actif ({saved.DailyDigest.Hour:00}:{saved.DailyDigest.Minute:00} {saved.DailyDigest.TimeZone})" : "inactif")}.",
            ok);

        if (!ok)
            return BadRequest(new { ok = false, message, config = saved });

        return Ok(new { ok = true, message, config = saved });
    }

    [HttpPost("test")]
    public async Task<IActionResult> TestWebhook([FromBody] TestWebhookRequest? request)
    {
        var (ok, message) = await _alertService.SendTestEmbedAsync(request?.DiscordWebhookUrl);
        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }

    [HttpPost("test-channel")]
    public async Task<IActionResult> TestChannel([FromBody] TestChannelRequest request, CancellationToken ct)
    {
        var (ok, message) = await _alertService.SendTestChannelAsync(request, ct);
        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }

    [HttpPost("digest/send")]
    public async Task<IActionResult> SendDailyDigestNow([FromBody] TestWebhookRequest? request)
    {
        var (ok, message) = await _alertService.SendDailyDigestAsync(
            manual: true,
            overrideWebhookUrl: request?.DiscordWebhookUrl);

        _audit.Log("alerts", ok ? "info" : "warn", "daily_digest_manual",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Envoi manuel du rapport quotidien Discord : {message}", ok);

        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }

    [HttpPost("sensitive-test")]
    public async Task<IActionResult> TestSensitiveCommand([FromBody] TestSensitiveCommandRequest req)
    {
        var cmd = (req.Command ?? "").Trim();
        if (string.IsNullOrWhiteSpace(cmd))
            return BadRequest(new { ok = false, message = "Saisissez une commande à tester." });

        var cfg = _alertService.GetConfig();
        var matched = SensitiveCommandMonitorService.MatchCommand(cmd, cfg.SensitiveCommands);
        var redacted = AuditService.RedactSecrets(cmd);

        if (matched == null)
        {
            return Ok(new
            {
                ok = true,
                matched = false,
                redactedCommand = redacted,
                message = "Aucune règle active ne correspond à cette commande."
            });
        }

        string? discordStatus = null;
        if (req.SendDiscord)
        {
            var user = string.IsNullOrWhiteSpace(req.Username) ? "test" : req.Username.Trim();
            var (_, dMsg) = await _alertService.SendSensitiveCommandEmbedAsync(user, "test-panel", redacted, matched);
            discordStatus = dMsg;
        }

        return Ok(new
        {
            ok = true,
            matched = true,
            rule = matched,
            redactedCommand = redacted,
            discordStatus,
            message = $"Correspondance détectée : {matched.Name} ({matched.Category}, {matched.Severity})."
        });
    }
}
