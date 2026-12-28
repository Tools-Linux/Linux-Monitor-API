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
    private readonly BackupRestoreService _backupRestore;
    private readonly UpdateSchedulerModuleService _systemUpdates;
    private readonly DockerMonitorService _dockerMonitor;
    private readonly SpeedtestModuleService _speedtest;
    private readonly DiskCleanerModuleService _diskCleaner;
    private readonly Fail2banModuleService _fail2ban;

    public ModulesController(
        ModulesService modules,
        BackupRestoreService backupRestore,
        UpdateSchedulerModuleService systemUpdates,
        DockerMonitorService dockerMonitor,
        SpeedtestModuleService speedtest,
        DiskCleanerModuleService diskCleaner,
        Fail2banModuleService fail2ban,
        AuditService audit,
        AuthService auth)
    {
        _modules = modules;
        _backupRestore = backupRestore;
        _systemUpdates = systemUpdates;
        _dockerMonitor = dockerMonitor;
        _speedtest = speedtest;
        _diskCleaner = diskCleaner;
        _fail2ban = fail2ban;
        _audit = audit;
        _auth = auth;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] bool force = false)
    {
        var modules = await _modules.GetModulesAsync(force);
        modules.Add(await _backupRestore.GetSummaryAsync(force));
        modules.Add(await _systemUpdates.GetSummaryAsync(force));
        modules.Add(await _dockerMonitor.GetSummaryAsync(force));
        modules.Add(await _speedtest.GetSummaryAsync(force));
        modules.Add(await _diskCleaner.GetSummaryAsync(force));
        modules.Add(await _fail2ban.GetSummaryAsync(force));
        return Ok(new { modules });
    }

    [HttpGet("fail2ban")]
    public async Task<IActionResult> GetFail2ban([FromQuery] bool force = false)
    {
        return Ok(await _fail2ban.GetDetailsAsync(force));
    }

    [HttpPost("fail2ban/install")]
    public IActionResult InstallFail2ban()
    {
        var (ok, message) = _fail2ban.TriggerInstallOrUpdate(update: false);
        _audit.Log("modules", ok ? "info" : "warn", "fail2ban_install", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : Conflict(new { ok = false, message });
    }

    [HttpPost("fail2ban/update")]
    public IActionResult UpdateFail2ban()
    {
        var (ok, message) = _fail2ban.TriggerInstallOrUpdate(update: true);
        _audit.Log("modules", ok ? "info" : "warn", "fail2ban_update", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : Conflict(new { ok = false, message });
    }

    [HttpPost("fail2ban/uninstall")]
    public IActionResult UninstallFail2ban()
    {
        var (ok, message) = _fail2ban.TriggerUninstall();
        _audit.Log("modules", ok ? "warn" : "info", "fail2ban_uninstall", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : Conflict(new { ok = false, message });
    }

    [HttpPost("fail2ban/config")]
    public IActionResult SaveFail2banConfig([FromBody] Fail2banConfig req)
    {
        var (ok, message, config) = _fail2ban.UpdateConfig(req);
        _audit.Log("modules", ok ? "info" : "warn", "fail2ban_config", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message, config }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("fail2ban/ban")]
    public async Task<IActionResult> BanFail2banIp([FromBody] Fail2banIpActionRequest req, CancellationToken ct)
    {
        var (ok, message) = await _fail2ban.BanIpAsync(req.Jail, req.Ip, ct);
        _audit.Log("security", ok ? "warn" : "info", "fail2ban_ban", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("fail2ban/unban")]
    public async Task<IActionResult> UnbanFail2banIp([FromBody] Fail2banIpActionRequest req, CancellationToken ct)
    {
        var (ok, message) = await _fail2ban.UnbanIpAsync(req.Jail, req.Ip, ct);
        _audit.Log("security", ok ? "info" : "warn", "fail2ban_unban", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpGet("disk-cleaner")]
    public async Task<IActionResult> GetDiskCleaner([FromQuery] bool force = false)
    {
        return Ok(await _diskCleaner.GetDetailsAsync(force));
    }

    [HttpPost("disk-cleaner/install")]
    public IActionResult InstallDiskCleaner()
    {
        var (ok, message) = _diskCleaner.TriggerInstallOrUpdate(update: false);
        _audit.Log("modules", ok ? "info" : "warn", "disk_cleaner_install", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : Conflict(new { ok = false, message });
    }

    [HttpPost("disk-cleaner/update")]
    public IActionResult UpdateDiskCleaner()
    {
        var (ok, message) = _diskCleaner.TriggerInstallOrUpdate(update: true);
        _audit.Log("modules", ok ? "info" : "warn", "disk_cleaner_update", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : Conflict(new { ok = false, message });
    }

    [HttpPost("disk-cleaner/uninstall")]
    public IActionResult UninstallDiskCleaner()
    {
        var (ok, message) = _diskCleaner.TriggerUninstall();
        _audit.Log("modules", ok ? "warn" : "info", "disk_cleaner_uninstall", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message }) : Conflict(new { ok = false, message });
    }

    [HttpPost("disk-cleaner/clean")]
    public async Task<IActionResult> RunDiskCleaner([FromBody] DiskCleanerRunRequest req, CancellationToken ct)
    {
        var (ok, message, result) = await _diskCleaner.CleanTargetsAsync(req, ct);
        _audit.Log("modules", ok ? "info" : "warn", "disk_cleaner_run", AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext), message, ok);
        return ok ? Ok(new { ok = true, message, result }) : BadRequest(new { ok = false, message });
    }

    [HttpGet("speedtest")]
    public async Task<IActionResult> GetSpeedtest([FromQuery] bool force = false)
    {
        return Ok(await _speedtest.GetDetailsAsync(force));
    }

    [HttpPost("speedtest/install")]
    public IActionResult InstallSpeedtest()
    {
        var (ok, message) = _speedtest.TriggerInstallOrUpdate(update: false);
        LogSpeedtestAction("module_install", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("speedtest/update")]
    public IActionResult UpdateSpeedtest()
    {
        var (ok, message) = _speedtest.TriggerInstallOrUpdate(update: true);
        LogSpeedtestAction("module_update", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("speedtest/uninstall")]
    public IActionResult UninstallSpeedtest()
    {
        var (ok, message) = _speedtest.TriggerUninstall();
        LogSpeedtestAction("module_uninstall", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("speedtest/run")]
    public IActionResult RunSpeedtest()
    {
        var (ok, message) = _speedtest.TriggerRun("manual");
        LogSpeedtestAction("speedtest_run", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPut("speedtest/config")]
    public IActionResult UpdateSpeedtestConfig([FromBody] SpeedtestConfig req)
    {
        var (ok, message, config) = _speedtest.UpdateConfig(req);
        LogSpeedtestAction("speedtest_config", message, ok);
        return ok ? Ok(new { ok = true, message, config }) : BadRequest(new { ok = false, message, config });
    }

    private void LogSpeedtestAction(string action, string message, bool ok)
    {
        _audit.Log("modules", ok ? "info" : "warn", action,
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Linux-Monitor Speedtest : {message}", ok);
    }

    [HttpGet("docker-monitor")]
    public async Task<IActionResult> GetDockerMonitor([FromQuery] bool force = false)
    {
        return Ok(await _dockerMonitor.GetDetailsAsync(force));
    }

    [HttpPost("docker-monitor/install")]
    public IActionResult InstallDockerMonitor()
    {
        var (ok, message) = _dockerMonitor.TriggerInstallOrUpdate(update: false);
        LogDockerAction("module_install", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("docker-monitor/update")]
    public IActionResult UpdateDockerMonitor()
    {
        var (ok, message) = _dockerMonitor.TriggerInstallOrUpdate(update: true);
        LogDockerAction("module_update", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("docker-monitor/uninstall")]
    public IActionResult UninstallDockerMonitor()
    {
        var (ok, message) = _dockerMonitor.TriggerUninstall();
        LogDockerAction("module_uninstall", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("docker-monitor/containers/{id}/{action}")]
    public async Task<IActionResult> ControlDockerContainer(string id, string action)
    {
        var (ok, message) = await _dockerMonitor.ControlContainerAsync(id, action);
        LogDockerAction($"docker_{action}", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpGet("docker-monitor/containers/{id}/logs")]
    public async Task<IActionResult> GetDockerContainerLogs(string id, [FromQuery] int tail = 150)
    {
        var (ok, logs, error) = await _dockerMonitor.GetContainerLogsAsync(id, tail);
        return ok
            ? Ok(new { ok = true, logs })
            : BadRequest(new { ok = false, logs, message = error ?? "Impossible de lire les logs." });
    }

    private void LogDockerAction(string action, string message, bool ok)
    {
        _audit.Log("modules", ok ? "info" : "warn", action,
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Linux-Monitor Docker : {message}", ok);
    }

    [HttpGet("system-updates")]
    public async Task<IActionResult> GetSystemUpdates([FromQuery] bool force = false)
    {
        return Ok(await _systemUpdates.GetDetailsAsync(force));
    }

    [HttpPost("system-updates/install")]
    public IActionResult InstallSystemUpdates()
    {
        var (ok, message) = _systemUpdates.TriggerInstallOrUpdate(update: false);
        LogSystemUpdateAction("module_install", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("system-updates/update")]
    public IActionResult UpdateSystemUpdates()
    {
        var (ok, message) = _systemUpdates.TriggerInstallOrUpdate(update: true);
        LogSystemUpdateAction("module_update", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("system-updates/uninstall")]
    public IActionResult UninstallSystemUpdates()
    {
        var (ok, message) = _systemUpdates.TriggerUninstall();
        LogSystemUpdateAction("module_uninstall", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPut("system-updates/config")]
    public async Task<IActionResult> UpdateSystemUpdatesConfig([FromBody] UpdateSchedulerConfigRequest request)
    {
        var (ok, message, config) = await _systemUpdates.UpdateConfigAsync(request);
        LogSystemUpdateAction("system_update_config", message, ok);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }

    [HttpPost("system-updates/run")]
    public IActionResult RunSystemUpdates()
    {
        var (ok, message) = _systemUpdates.TriggerUpdate();
        LogSystemUpdateAction("system_update_run", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    private void LogSystemUpdateAction(string action, string message, bool ok)
    {
        _audit.Log("modules", ok ? "info" : "warn", action,
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Linux-Monitor System Updates : {message}", ok);
    }

    [HttpGet("backup-restore")]
    public async Task<IActionResult> GetBackupRestore([FromQuery] bool force = false)
    {
        return Ok(await _backupRestore.GetDetailsAsync(force));
    }

    [HttpPost("backup-restore/install")]
    public IActionResult InstallBackupRestore()
    {
        var (ok, message) = _backupRestore.TriggerInstallOrUpdate(update: false);
        LogBackupAction("module_install", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("backup-restore/update")]
    public IActionResult UpdateBackupRestore()
    {
        var (ok, message) = _backupRestore.TriggerInstallOrUpdate(update: true);
        LogBackupAction("module_update", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("backup-restore/uninstall")]
    public IActionResult UninstallBackupRestore()
    {
        var (ok, message) = _backupRestore.TriggerUninstall();
        LogBackupAction("module_uninstall", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPut("backup-restore/config")]
    public async Task<IActionResult> UpdateBackupRestoreConfig([FromBody] BackupRestoreConfigRequest request)
    {
        var (ok, message, config) = await _backupRestore.UpdateConfigAsync(request);
        LogBackupAction("backup_config", message, ok);
        return ok
            ? Ok(new { ok = true, message, config })
            : BadRequest(new { ok = false, message, config });
    }

    [HttpPost("backup-restore/backup")]
    public IActionResult CreateBackup()
    {
        var (ok, message) = _backupRestore.TriggerBackup();
        LogBackupAction("backup_create", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpPost("backup-restore/restore")]
    public IActionResult RestoreBackup([FromBody] BackupRestoreRequest request)
    {
        var (ok, message) = _backupRestore.TriggerRestore(request.BackupId);
        LogBackupAction("backup_restore", message, ok);
        return ok ? Ok(new { ok = true, message }) : BadRequest(new { ok = false, message });
    }

    [HttpGet("backup-restore/export/{backupId}")]
    public async Task<IActionResult> ExportBackup(string backupId)
    {
        var archive = await _backupRestore.OpenBackupArchiveAsync(backupId);
        if (archive is null)
            return NotFound(new { ok = false, message = "Archive introuvable." });

        LogBackupAction("backup_export", $"Export de {backupId}.", true);
        return File(archive, "application/gzip", backupId, enableRangeProcessing: true);
    }

    private void LogBackupAction(string action, string message, bool ok)
    {
        _audit.Log("modules", ok ? "info" : "warn", action,
            AuditService.GetActor(HttpContext, _auth), AuditService.GetClientIp(HttpContext),
            $"Linux-Monitor Backup : {message}", ok);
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
