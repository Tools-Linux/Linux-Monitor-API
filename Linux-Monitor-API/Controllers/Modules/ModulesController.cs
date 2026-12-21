using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Modules;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Modules;

[ApiController]
[Route("api/modules")]
public class ModulesController : ControllerBase
{
    private readonly ModulesService _modules;

    public ModulesController(ModulesService modules) => _modules = modules;

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] bool force = false)
    {
        var modules = await _modules.GetModulesAsync(force);
        return Ok(new { modules });
    }

    [HttpGet("ssh-monitor")]
    public async Task<IActionResult> GetSshMonitor([FromQuery] bool force = false)
    {
        return Ok(await _modules.GetSshMonitorDetailsAsync(force));
    }

    [HttpPost("ssh-monitor/install")]
    public IActionResult InstallSshMonitor()
    {
        var (ok, message) = _modules.TriggerInstallOrUpdate(isUpdate: false);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("ssh-monitor/update")]
    public IActionResult UpdateSshMonitor()
    {
        var (ok, message) = _modules.TriggerInstallOrUpdate(isUpdate: true);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("ssh-monitor/uninstall")]
    public IActionResult UninstallSshMonitor()
    {
        var (ok, message) = _modules.TriggerUninstall();
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("ssh-monitor/service/{actionName}")]
    public async Task<IActionResult> ControlSshMonitorService(string actionName)
    {
        var (ok, message) = await _modules.ControlServiceAsync(actionName);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPut("ssh-monitor/config")]
    public IActionResult UpdateSshMonitorConfig([FromBody] SshMonitorConfigUpdateRequest req)
    {
        var (ok, message, config) = _modules.UpdateConfig(req);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }

    [HttpPost("ssh-monitor/whitelist")]
    public IActionResult AddWhitelistIp([FromBody] WhitelistIpRequest req)
    {
        var (ok, message, config) = _modules.AddWhitelistIp(req.Ip);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }

    [HttpDelete("ssh-monitor/whitelist/{ip}")]
    public IActionResult RemoveWhitelistIp(string ip)
    {
        var (ok, message, config) = _modules.RemoveWhitelistIp(ip);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }
}
