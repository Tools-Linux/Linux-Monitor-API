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
}
