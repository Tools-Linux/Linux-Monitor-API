using Linux_Monitor_API.Services.Version;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Version;

[ApiController]
[Route("api/version")]
public class VersionController : ControllerBase
{
    private readonly VersionService _versionService;
    private readonly SelfUpdateService _selfUpdate;

    public VersionController(VersionService versionService, SelfUpdateService selfUpdate)
    {
        _versionService = versionService;
        _selfUpdate = selfUpdate;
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
        if (!ok)
            return BadRequest(new { ok = false, message, status = _selfUpdate.GetStatus() });

        return Ok(new { ok = true, message, status = _selfUpdate.GetStatus() });
    }
}
