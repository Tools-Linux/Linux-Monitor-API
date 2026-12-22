using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Version;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Version;

[ApiController]
[Route("api/version")]
public class VersionController : ControllerBase
{
    private readonly VersionService _versionService;
    private readonly SelfUpdateService _selfUpdate;
    private readonly AuditService _audit;
    private readonly AuthService _auth;

    public VersionController(
        VersionService versionService,
        SelfUpdateService selfUpdate,
        AuditService audit,
        AuthService auth)
    {
        _versionService = versionService;
        _selfUpdate = selfUpdate;
        _audit = audit;
        _auth = auth;
    }

    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] bool force = false)
    {
        var info = await _versionService.GetVersionInfoAsync(force);
        return Ok(new
        {
            api = info.Api,
            dashboard = info.Dashboard,
            checkedAt = info.CheckedAt,
            canWebUpdate = _selfUpdate.CanWebUpdate
        });
    }

    [HttpGet("update-status")]
    public IActionResult GetUpdateStatus()
    {
        return Ok(_selfUpdate.GetStatus());
    }

    [HttpPost("update")]
    public IActionResult TriggerUpdate()
    {
        var (ok, message) = _selfUpdate.TriggerUpdate();
        _audit.Log("system", ok ? "warn" : "warn", "panel_self_update",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Mise à jour web Linux-Monitor : {message}", ok);

        if (!ok)
            return BadRequest(new { ok = false, message, status = _selfUpdate.GetStatus() });

        return Ok(new { ok = true, message, status = _selfUpdate.GetStatus() });
    }
}
