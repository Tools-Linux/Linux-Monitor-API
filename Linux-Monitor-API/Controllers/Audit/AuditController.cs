using Linux_Monitor_API.Services.Audit;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Audit;

[ApiController]
[Route("api/audit")]
public class AuditController : ControllerBase
{
    private readonly AuditService _audit;

    public AuditController(AuditService audit) => _audit = audit;

    [HttpGet]
    public IActionResult Get(
        [FromQuery] string? category = null,
        [FromQuery] string? severity = null,
        [FromQuery] string? search = null,
        [FromQuery] int limit = 200)
    {
        var logs = _audit.Query(category, severity, search, limit);
        var stats24h = _audit.GetStatsLast24h();
        return Ok(new
        {
            count = logs.Count,
            stats24h,
            logs
        });
    }
}
