using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Power;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Power;

[ApiController]
[Route("api/system/power")]
public class PowerController : ControllerBase
{
    private readonly PowerService _power;
    private readonly AuthService _auth;

    public PowerController(PowerService power, AuthService auth)
    {
        _power = power;
        _auth = auth;
    }

    [HttpGet("status")]
    public IActionResult GetStatus()
    {
        return Ok(_power.GetStatus());
    }

    [HttpPost("reboot")]
    public async Task<IActionResult> Reboot([FromBody] PowerActionRequest req)
    {
        var actor = AuditService.GetActor(HttpContext, _auth);
        var ip = AuditService.GetClientIp(HttpContext);
        var (ok, statusCode, message) = await _power.ExecutePowerActionAsync(
            "reboot", req.Password, req.Confirmation, actor, ip);

        if (!ok)
            return StatusCode(statusCode, new { ok = false, message });

        return Ok(new { ok = true, message });
    }

    [HttpPost("shutdown")]
    public async Task<IActionResult> Shutdown([FromBody] PowerActionRequest req)
    {
        var actor = AuditService.GetActor(HttpContext, _auth);
        var ip = AuditService.GetClientIp(HttpContext);
        var (ok, statusCode, message) = await _power.ExecutePowerActionAsync(
            "shutdown", req.Password, req.Confirmation, actor, ip);

        if (!ok)
            return StatusCode(statusCode, new { ok = false, message });

        return Ok(new { ok = true, message });
    }
}
