using Linux_Monitor_API.Services.CPU;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.CPU;

[ApiController]
[Route("api/cpu")]
public class CpuController : ControllerBase
{
    private readonly CpuServices _cpuServices;

    public CpuController(CpuServices cpuServices) => _cpuServices = cpuServices;

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        return Ok(await _cpuServices.Get());
    }
}
