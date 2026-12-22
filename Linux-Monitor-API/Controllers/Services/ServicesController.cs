using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Services;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Services;

[ApiController]
[Route("api/services")]
public class ServicesController : ControllerBase
{
    private readonly ServicesManager _manager;
    private readonly AuditService _audit;
    private readonly AuthService _auth;

    public ServicesController(ServicesManager manager, AuditService audit, AuthService auth)
    {
        _manager = manager;
        _audit = audit;
        _auth = auth;
    }

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        return Ok(await _manager.GetServicesSnapshotAsync());
    }

    [HttpPost("{name}/{actionName}")]
    public async Task<IActionResult> Control(string name, string actionName)
    {
        var (ok, message) = await _manager.ControlServiceAsync(name, actionName);
        var sev = actionName.Equals("stop", StringComparison.OrdinalIgnoreCase) ? "warn" : "info";
        _audit.Log("services", ok ? sev : "warn", $"service_{actionName}",
            AuditService.GetActor(HttpContext, _auth),
            AuditService.GetClientIp(HttpContext),
            $"Service « {name} » ({actionName}) : {message}", ok);

        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }
}
