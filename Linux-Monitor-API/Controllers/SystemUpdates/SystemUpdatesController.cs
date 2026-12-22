using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.SystemUpdates;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.SystemUpdates;

[ApiController]
[Route("api/system/updates")]
public class SystemUpdatesController : ControllerBase
{
    private readonly SystemUpdatesService _updates;
    private readonly AuthService _auth;

    public SystemUpdatesController(SystemUpdatesService updates, AuthService auth)
    {
        _updates = updates;
        _auth = auth;
    }

    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] bool refresh = false)
    {
        return Ok(await _updates.GetUpdatesAsync(refresh));
    }

    [HttpGet("status")]
    public IActionResult GetStatus()
    {
        return Ok(_updates.GetStatusSnapshot());
    }

    [HttpPost("upgrade")]
    public IActionResult TriggerUpgrade()
    {
        var actor = AuditService.GetActor(HttpContext, _auth);
        var ip = AuditService.GetClientIp(HttpContext);
        var (ok, statusCode, message) = _updates.TriggerUpgrade(actor, ip);

        if (!ok)
            return StatusCode(statusCode, new { ok = false, message, status = _updates.GetStatusSnapshot() });

        return Ok(new { ok = true, message, status = _updates.GetStatusSnapshot() });
    }
}
