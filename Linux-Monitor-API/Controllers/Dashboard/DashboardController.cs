using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.Information;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Network;
using Linux_Monitor_API.Services.Processes;
using Linux_Monitor_API.Services.Services;
using Linux_Monitor_API.Services.Version;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Dashboard;

[ApiController]
[Route("api")]
public class DashboardController : ControllerBase
{
    private readonly CpuServices _cpu;
    private readonly MemoryServices _memory;
    private readonly DiskServices _disk;
    private readonly InformationServices _info;
    private readonly NetworkServices _network;
    private readonly ProcessesServices _processes;
    private readonly ServicesManager _services;
    private readonly VersionService _version;

    public DashboardController(
        CpuServices cpu,
        MemoryServices memory,
        DiskServices disk,
        InformationServices info,
        NetworkServices network,
        ProcessesServices processes,
        ServicesManager services,
        VersionService version)
    {
        _cpu = cpu;
        _memory = memory;
        _disk = disk;
        _info = info;
        _network = network;
        _processes = processes;
        _services = services;
        _version = version;
    }

    [HttpGet("health")]
    public IActionResult Health() => Ok(new
    {
        status = "ok",
        version = _version.ApiVersion,
        dashboardVersion = _version.GetDashboardVersion(),
        timestamp = DateTimeOffset.UtcNow.ToString("O")
    });

    [HttpGet("dashboard")]
    public async Task<IActionResult> GetDashboard()
    {
        var memoryTask = _memory.GetAsync();
        var cpuTask = _cpu.Get();
        var diskTask = _disk.Get();
        var infoTask = _info.Get();
        var netTask = _network.GetNetworkAsync();
        var procTask = _processes.GetAsync(40);
        var svcTask = _services.GetServicesSnapshotAsync();

        await Task.WhenAll(memoryTask, cpuTask, diskTask, infoTask, netTask, procTask, svcTask);

        return Ok(new
        {
            type = "dashboard",
            timestamp = DateTimeOffset.UtcNow.ToString("O"),
            memory = memoryTask.Result,
            cpu = cpuTask.Result,
            disk = diskTask.Result,
            information = infoTask.Result,
            network = netTask.Result,
            processes = procTask.Result,
            services = svcTask.Result
        });
    }
}
