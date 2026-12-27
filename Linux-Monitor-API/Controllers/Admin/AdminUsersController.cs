using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Admin;

[ApiController]
[Route("api/admin/users")]
public class AdminUsersController : ControllerBase
{
    private readonly AuthService _auth;
    private readonly AuditService _audit;

    public AdminUsersController(AuthService auth, AuditService audit)
    {
        _auth = auth;
        _audit = audit;
    }

    private bool EnsureAdmin(out AuthenticatedUser? actor)
    {
        actor = _auth.GetCurrentUser(HttpContext);
        return actor != null && string.Equals(actor.Role, PanelRoles.Admin, StringComparison.OrdinalIgnoreCase);
    }

    [HttpGet]
    public IActionResult List()
    {
        if (!EnsureAdmin(out _))
            return StatusCode(StatusCodes.Status403Forbidden, new { ok = false, message = "Accès réservé aux Administrateurs." });

        var users = _auth.ListUsers();
        var sessions = _auth.GetActiveSessions(HttpContext);

        return Ok(new
        {
            users,
            stats = new
            {
                total = users.Count,
                admins = users.Count(u => u.Role == PanelRoles.Admin),
                operators = users.Count(u => u.Role == PanelRoles.Operator),
                viewers = users.Count(u => u.Role == PanelRoles.Viewer),
                disabled = users.Count(u => !u.Enabled),
                activeSessions = sessions.Count
            }
        });
    }

    [HttpPost]
    public IActionResult Create([FromBody] CreatePanelUserRequest req)
    {
        if (!EnsureAdmin(out var actor))
            return StatusCode(StatusCodes.Status403Forbidden, new { ok = false, message = "Accès réservé aux Administrateurs." });

        var ip = AuditService.GetClientIp(HttpContext);
        var (ok, message, user) = _auth.CreateUser(req, actor!.Username);

        _audit.Log("auth", ok ? "info" : "warn", "admin_user_create", actor.Username, ip,
            ok ? $"Compte « {user!.Username} » créé avec le grade {PanelRoles.LabelFr(user.Role)}." : message,
            success: ok);

        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message, user });
    }

    [HttpPut("{id:long}")]
    public IActionResult Update(long id, [FromBody] UpdatePanelUserRequest req)
    {
        if (!EnsureAdmin(out var actor))
            return StatusCode(StatusCodes.Status403Forbidden, new { ok = false, message = "Accès réservé aux Administrateurs." });

        var ip = AuditService.GetClientIp(HttpContext);
        var (ok, message, target) = _auth.UpdateUser(id, req);

        _audit.Log("auth", ok ? "info" : "warn", "admin_user_update", actor!.Username, ip,
            ok ? $"Compte « {target} » modifié (grade={req.Role ?? "inchangé"}, actif={req.Enabled?.ToString() ?? "inchangé"}, mdp={(!string.IsNullOrEmpty(req.Password) ? "réinitialisé" : "inchangé")})." : message,
            success: ok);

        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }

    [HttpDelete("{id:long}")]
    public IActionResult Delete(long id)
    {
        if (!EnsureAdmin(out var actor))
            return StatusCode(StatusCodes.Status403Forbidden, new { ok = false, message = "Accès réservé aux Administrateurs." });

        var ip = AuditService.GetClientIp(HttpContext);
        var (ok, message, deletedUser) = _auth.DeleteUser(id);

        _audit.Log("auth", ok ? "warn" : "info", "admin_user_delete", actor!.Username, ip,
            ok ? $"Compte « {deletedUser} » supprimé." : message,
            success: ok);

        if (!ok)
            return BadRequest(new { ok = false, message });

        return Ok(new { ok = true, message });
    }

    [HttpPost("{id:long}/revoke-sessions")]
    public IActionResult RevokeUserSessions(long id)
    {
        if (!EnsureAdmin(out var actor))
            return StatusCode(StatusCodes.Status403Forbidden, new { ok = false, message = "Accès réservé aux Administrateurs." });

        var users = _auth.ListUsers();
        var target = users.FirstOrDefault(u => u.Id == id);
        if (target == null)
            return NotFound(new { ok = false, message = "Compte introuvable." });

        var count = _auth.RevokeUserSessions(target.Username);
        _audit.Log("auth", "warn", "admin_user_sessions_revoked", actor!.Username, AuditService.GetClientIp(HttpContext),
            $"Sessions de « {target.Username} » révoquées ({count}).", success: true);

        return Ok(new { ok = true, revokedCount = count, message = $"{count} session(s) révoquée(s) pour {target.Username}." });
    }
}
