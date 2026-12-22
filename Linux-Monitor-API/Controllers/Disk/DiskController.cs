using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.History;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Disk;

[ApiController]
[Route("api/disk")]
public class DiskController : ControllerBase
{
    private readonly DiskServices _disk;
    private readonly MetricsHistoryService _history;

    public DiskController(DiskServices disk, MetricsHistoryService history)
    {
        _disk = disk;
        _history = history;
    }

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        var disk = await _disk.Get();
        return Ok(disk);
    }

    [HttpGet("folders")]
    public async Task<IActionResult> GetFolders([FromQuery] string? path = "/", [FromQuery] int limit = 15)
    {
        var (ok, error, data) = await _disk.GetLargestFoldersAsync(path, limit);
        if (!ok)
            return BadRequest(new { ok = false, message = error });

        return Ok(data);
    }

    [HttpGet("prediction")]
    public async Task<IActionResult> GetPrediction()
    {
        var disk = await _disk.Get();
        var prediction = _history.GetDiskPrediction(disk.Usage, disk.TotalGb, disk.UsedGb, disk.FreeGb);
        return Ok(prediction);
    }
}
