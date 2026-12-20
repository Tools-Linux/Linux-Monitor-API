using Linux_Monitor_API.Services.Services;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Services;

[ApiController]
[Route("api/services")]
public class ServicesController : ControllerBase
{
    private readonly ServicesManager _manager;

    public ServicesController(ServicesManager manager) => _manager = manager;

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        return Ok(await _manager.GetServicesSnapshotAsync());
    }

    [HttpPost("{name}/{actionName}")]
    public async Task<IActionResult> Control(string name, string actionName)
    {
        var (ok, message) = await _manager.ControlServiceAsync(name, actionName);
        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }
}
