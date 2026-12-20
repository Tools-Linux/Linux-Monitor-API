using Linux_Monitor_API.Services.Information;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Information;

[ApiController]
[Route("api/information")]
public class InformationController : ControllerBase
{
    private readonly InformationServices _informationServices;

    public InformationController(InformationServices informationServices) =>
        _informationServices = informationServices;

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        return Ok(await _informationServices.Get());
    }
}
