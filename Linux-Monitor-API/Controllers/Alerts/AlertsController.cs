using Linux_Monitor_API.Models.Alerts;
using Linux_Monitor_API.Services.Alerts;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Alerts;

[ApiController]
[Route("api/alerts")]
public class AlertsController : ControllerBase
{
    private readonly DiscordAlertService _alertService;

    public AlertsController(DiscordAlertService alertService) => _alertService = alertService;

    [HttpGet("config")]
    public IActionResult GetConfig()
    {
        return Ok(_alertService.GetConfig());
    }

    [HttpPut("config")]
    public IActionResult UpdateConfig([FromBody] AlertConfig config)
    {
        var (ok, message, saved) = _alertService.UpdateConfig(config);
        if (!ok)
            return BadRequest(new { ok = false, message, config = saved });

        return Ok(new { ok = true, message, config = saved });
    }

    [HttpPost("test")]
    public async Task<IActionResult> TestWebhook([FromBody] TestWebhookRequest? request)
    {
        var (ok, message) = await _alertService.SendTestEmbedAsync(request?.DiscordWebhookUrl);
        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }
}
