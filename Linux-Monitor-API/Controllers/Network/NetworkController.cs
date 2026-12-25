using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Network;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Network;

[ApiController]
[Route("api/network")]
public class NetworkController : ControllerBase
{
    private readonly NetworkServices _networkServices;

    public NetworkController(NetworkServices networkServices) => _networkServices = networkServices;

    [HttpGet]
    public async Task<IActionResult> GetNetwork()
    {
        return Ok(await _networkServices.GetNetworkAsync());
    }

    [HttpGet("ddos")]
    public IActionResult GetDdosStatus([FromQuery] double rxThresholdMbps = 1000, [FromQuery] int synThreshold = 100)
    {
        return Ok(_networkServices.GetDdosStatus(rxThresholdMbps, synThreshold));
    }

    [HttpGet("ports")]
    public async Task<IActionResult> GetListeningPorts()
    {
        var (source, ports) = await _networkServices.GetListeningPortsAsync();
        return Ok(new
        {
            source,
            count = ports.Count,
            ports
        });
    }

    [HttpGet("gateway")]
    public IActionResult GetGateway()
    {
        return Ok(_networkServices.GetDefaultGateway());
    }

    [HttpGet("ping")]
    public async Task<IActionResult> Ping([FromQuery] string target = "1.1.1.1")
    {
        var ip = AuditService.GetClientIp(HttpContext);
        var (rateLimited, badRequest, result) = await _networkServices.PingAsync(target, ip);

        if (rateLimited)
            return StatusCode(StatusCodes.Status429TooManyRequests, result);

        if (badRequest)
            return BadRequest(result);

        return Ok(result);
    }
}
