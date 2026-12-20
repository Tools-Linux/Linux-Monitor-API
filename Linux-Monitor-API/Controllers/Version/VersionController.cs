using Linux_Monitor_API.Services.Version;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Version;

[ApiController]
[Route("api/version")]
public class VersionController : ControllerBase
{
    private readonly VersionService _versionService;

    public VersionController(VersionService versionService) => _versionService = versionService;

    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] bool force = false)
    {
        return Ok(await _versionService.GetVersionInfoAsync(force));
    }
}
