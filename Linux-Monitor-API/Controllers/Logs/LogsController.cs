using Linux_Monitor_API.Services.Logs;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Logs;

[ApiController]
[Route("api/logs")]
public class LogsController : ControllerBase
{
    private readonly LogsServices _logsServices;

    public LogsController(LogsServices logsServices) => _logsServices = logsServices;

    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] int count = 100)
    {
        var logs = await _logsServices.Get(count);
        return Ok(logs);
    }
}
