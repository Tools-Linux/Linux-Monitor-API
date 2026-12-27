using System.Net;
using Linux_Monitor_API.Models.Firewall;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Firewall;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Firewall;

[ApiController]
[Route("api/firewall")]
public class FirewallController(FirewallService firewall, AuditService audit, AuthService auth) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> Get()
    {
        try
        {
            return Ok(await firewall.GetSnapshotAsync(GetClient()));
        }
        catch (FirewallException ex)
        {
            return StatusCode(500, new { ok = false, message = ex.Message });
        }
    }

    [HttpPost("rules")]
    public Task<IActionResult> Add([FromBody] FirewallRuleRequest request) =>
        RunAsync("firewall_rule_add", "info", request.AcceptLockout, () => firewall.AddRuleAsync(request, GetClient()));

    [HttpPut("rules/{id}")]
    public Task<IActionResult> Update(string id, [FromBody] FirewallRuleRequest request) =>
        RunAsync("firewall_rule_update", "info", request.AcceptLockout,
            () => firewall.UpdateRuleAsync(id, request, GetClient()));

    [HttpDelete("rules/{id}")]
    public Task<IActionResult> Delete(string id, [FromBody] FirewallConfirmRequest request) =>
        RunAsync("firewall_rule_delete", "warn", request.AcceptLockout,
            () => firewall.DeleteRuleAsync(id, request.AcceptLockout, GetClient()));

    [HttpPost("enable")]
    public Task<IActionResult> Enable([FromBody] FirewallConfirmRequest request) =>
        RunAsync("firewall_enable", "warn", request.AcceptLockout,
            () => firewall.SetActiveAsync(true, request.AcceptLockout, GetClient()));

    [HttpPost("disable")]
    public Task<IActionResult> Disable([FromBody] FirewallConfirmRequest request) =>
        RunAsync("firewall_disable", "critical", false,
            () => firewall.SetActiveAsync(false, request.AcceptLockout, GetClient()));

    private async Task<IActionResult> RunAsync(
        string action, string severity, bool acceptedLockout, Func<Task<FirewallResult>> change)
    {
        FirewallResult result;
        try
        {
            result = await change();
        }
        catch (FirewallException ex)
        {
            result = new FirewallResult(500, ex.Message, "Changement du pare-feu interrompu");
        }

        if (result.Audit != null)
        {
            var details = result.Ok ? result.Audit : $"{result.Audit} — {result.Message}";
            if (acceptedLockout) details += " (risque de perte d'accès accepté)";
            audit.Log("firewall", acceptedLockout ? "critical" : result.Ok ? severity : "warn", action,
                AuditService.GetActor(HttpContext, auth), AuditService.GetClientIp(HttpContext), details, result.Ok);
        }
        return StatusCode(result.StatusCode, new { ok = result.Ok, message = result.Message, lockout = result.Lockout });
    }

    private FirewallClient GetClient()
    {
        var ip = AuditService.GetClientIp(HttpContext);
        return new FirewallClient(ip == "unknown" ? null : ip, GetPanelPort());
    }

    // Derrière un proxy installé sur ce serveur, le port à protéger est celui du proxy, pas celui de l'API
    private int GetPanelPort()
    {
        var original = Request.Headers["X-Original-For"].FirstOrDefault();
        if (IPEndPoint.TryParse(original ?? "", out var proxy) &&
            IPAddress.IsLoopback(proxy.Address.IsIPv4MappedToIPv6 ? proxy.Address.MapToIPv4() : proxy.Address))
            return Request.Host.Port ?? (Request.IsHttps ? 443 : 80);
        return HttpContext.Connection.LocalPort;
    }
}
