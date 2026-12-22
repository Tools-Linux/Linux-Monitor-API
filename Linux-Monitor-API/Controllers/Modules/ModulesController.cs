using Linux_Monitor_API.Models.Modules;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Modules;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Modules;

[ApiController]
[Route("api/modules")]
public class ModulesController : ControllerBase
{
    private readonly ModulesService _modules;
    private readonly AuditService _audit;
    private readonly AuthService _auth;

    public ModulesController(ModulesService modules, AuditService audit, AuthService auth)
    {
        _modules = modules;
        _audit = audit;
        _auth = auth;
    }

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
        _audit.Log("modules", ok ? "info" : "warn", "module_install",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Module SSH-Monitor (installation) : {message}", ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("ssh-monitor/update")]
    public IActionResult UpdateSshMonitor()
    {
        var (ok, message) = _modules.TriggerInstallOrUpdate(isUpdate: true);
        _audit.Log("modules", ok ? "info" : "warn", "module_update",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Module SSH-Monitor (mise à jour) : {message}", ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("ssh-monitor/uninstall")]
    public IActionResult UninstallSshMonitor()
    {
        var (ok, message) = _modules.TriggerUninstall();
        _audit.Log("modules", "warn", "module_uninstall",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Module SSH-Monitor (suppression) : {message}", ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("ssh-monitor/service/{actionName}")]
    public async Task<IActionResult> ControlSshMonitorService(string actionName)
    {
        var (ok, message) = await _modules.ControlServiceAsync(actionName);
        _audit.Log("modules", actionName == "stop" ? "warn" : "info", $"ssh_monitor_{actionName}",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Service SSH-Monitor ({actionName}) : {message}", ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPut("ssh-monitor/config")]
    public IActionResult UpdateSshMonitorConfig([FromBody] SshMonitorConfigUpdateRequest req)
    {
        var (ok, message, config) = _modules.UpdateConfig(req);
        _audit.Log("modules", ok ? "info" : "warn", "ssh_monitor_config",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Configuration SSH-Monitor modifiée : {message}", ok);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }

    [HttpPost("ssh-monitor/whitelist")]
    public IActionResult AddWhitelistIp([FromBody] WhitelistIpRequest req)
    {
        var (ok, message, config) = _modules.AddWhitelistIp(req.Ip);
        _audit.Log("modules", ok ? "info" : "warn", "ssh_monitor_whitelist_add",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Whitelist SSH-Monitor (+{req.Ip}) : {message}", ok);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }

    [HttpDelete("ssh-monitor/whitelist/{ip}")]
    public IActionResult RemoveWhitelistIp(string ip)
    {
        var (ok, message, config) = _modules.RemoveWhitelistIp(ip);
        _audit.Log("modules", ok ? "warn" : "warn", "ssh_monitor_whitelist_remove",
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Whitelist SSH-Monitor (-{ip}) : {message}", ok);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }
}
