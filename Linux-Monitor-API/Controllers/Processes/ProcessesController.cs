using Linux_Monitor_API.Services.Processes;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Processes;

[ApiController]
[Route("api/processes")]
public class ProcessesController : ControllerBase
{
    private readonly ProcessesServices _processesServices;

    public ProcessesController(ProcessesServices processesServices) =>
        _processesServices = processesServices;

    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] int limit = 50)
    {
        return Ok(await _processesServices.GetAsync(limit));
    }
}
