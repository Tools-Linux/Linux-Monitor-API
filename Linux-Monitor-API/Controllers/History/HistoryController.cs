using Linux_Monitor_API.Services.History;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.History;

[ApiController]
[Route("api/history")]
public class HistoryController : ControllerBase
{
    private readonly MetricsHistoryService _history;

    public HistoryController(MetricsHistoryService history) => _history = history;

    [HttpGet]
    public IActionResult Get([FromQuery] string range = "24h")
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "1h", "24h", "7d", "7j", "30d", "30j" };
        if (!allowed.Contains(range))
            return BadRequest(new { ok = false, message = "Plage invalide (attendu : 1h, 24h, 7d, 30d)." });

        return Ok(_history.GetHistory(range));
    }
}
