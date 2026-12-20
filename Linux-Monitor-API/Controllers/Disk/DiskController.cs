using Linux_Monitor_API.Services.Disk;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Disk;

[ApiController]
[Route("api/disk")]
public class DiskController : ControllerBase
{
    private readonly DiskServices _disk;

    public DiskController(DiskServices disk) => _disk = disk;

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        var disk = await _disk.Get();
        return Ok(disk);
    }
}
