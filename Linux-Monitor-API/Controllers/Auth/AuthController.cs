using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Auth;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly AuthService _auth;
    private readonly AuditService _audit;

    public AuthController(AuthService auth, AuditService audit)
    {
        _auth = auth;
        _audit = audit;
    }

    [HttpGet("status")]
    public IActionResult Status()
    {
        var enabled = _auth.IsEnabled;
        var current = _auth.GetCurrentUser(HttpContext);
        var authenticated = current != null;

        return Ok(new
        {
            enabled,
            authenticated,
            hasPassword = _auth.HasPassword,
            username = current?.Username,
            displayName = current?.DisplayName,
            role = current?.Role,
            isPrimaryAdmin = current?.IsPrimaryAdmin ?? false
        });
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest req)
    {
        var clientIp = AuditService.GetClientIp(HttpContext);
        var ua = HttpContext.Request.Headers.UserAgent.ToString();
        var attemptedUser = (req.Username ?? "").Trim();
        var (ok, rateLimited, message, token, user) = _auth.AuthenticateWithUser(attemptedUser, req.Password ?? "", clientIp, ua);

        if (rateLimited)
        {
            _audit.Log("auth", "critical", "login_rate_limited", attemptedUser, clientIp,
                "Tentative de connexion bloquée par anti-brute-force (trop d'échecs).", success: false);
            return StatusCode(StatusCodes.Status429TooManyRequests, new { ok = false, message });
        }

        if (!ok || user == null)
        {
            _audit.Log("auth", "warn", "login_failed", attemptedUser, clientIp,
                $"Échec de connexion au panel pour l'identifiant « {attemptedUser} ».", success: false);
            return Unauthorized(new { ok = false, message });
        }

        if (!string.IsNullOrEmpty(token))
            _auth.SetSessionCookie(HttpContext, token);

        _audit.Log("auth", "info", "login_success", user.Username, clientIp,
            $"Connexion réussie au panel Linux-Monitor (grade : {user.Role}).", success: true);

        return Ok(new
        {
            ok = true,
            message,
            token,
            username = user.Username,
            displayName = user.DisplayName,
            role = user.Role,
            isPrimaryAdmin = user.IsPrimaryAdmin
        });
    }

    [HttpPost("logout")]
    public IActionResult Logout()
    {
        var clientIp = AuditService.GetClientIp(HttpContext);
        var actor = AuditService.GetActor(HttpContext, _auth);
        _auth.LogoutSession(HttpContext);
        _audit.Log("auth", "info", "logout", actor, clientIp, "Déconnexion du panel.", success: true);
        return Ok(new { ok = true, message = "Déconnecté." });
    }

    [HttpPut("config")]
    public IActionResult UpdateConfig([FromBody] AuthConfigUpdateRequest req)
    {
        var clientIp = AuditService.GetClientIp(HttpContext);
        var ua = HttpContext.Request.Headers.UserAgent.ToString();
        var actor = AuditService.GetActor(HttpContext, _auth);

        if (!_auth.ValidateRequest(HttpContext))
            return Unauthorized(new { ok = false, message = "Authentification requise." });

        var (ok, message, token) = _auth.UpdateConfig(req, clientIp, ua);
        if (!ok)
        {
            _audit.Log("auth", "warn", "auth_config_update", actor, clientIp, message, success: false);
            return BadRequest(new { ok = false, message });
        }

        _auth.SetSessionCookie(HttpContext, token!);

        _audit.Log("auth", "info", "auth_config_update", _auth.Username, clientIp,
            $"Identifiants du panel enregistrés (utilisateur : {_auth.Username}{(!string.IsNullOrEmpty(req.Password) ? ", mot de passe modifié & sessions révoquées" : "")}).",
            success: true);

        return Ok(new
        {
            ok = true,
            message,
            enabled = _auth.IsEnabled,
            hasPassword = _auth.HasPassword,
            username = _auth.Username,
            token
        });
    }

    [HttpGet("sessions")]
    public IActionResult GetSessions()
    {
        var sessions = _auth.GetActiveSessions(HttpContext);
        return Ok(new
        {
            enabled = _auth.IsEnabled,
            count = sessions.Count,
            sessions
        });
    }

    [HttpDelete("sessions/{sid}")]
    public IActionResult RevokeSession(string sid)
    {
        var clientIp = AuditService.GetClientIp(HttpContext);
        var actor = AuditService.GetActor(HttpContext, _auth);
        var ok = _auth.RevokeSession(sid);

        _audit.Log("auth", "warn", "session_revoked", actor, clientIp,
            ok ? $"Session {sid} révoquée manuellement." : $"Échec de révocation de la session {sid}.", ok);

        if (!ok)
            return NotFound(new { ok = false, message = "Session introuvable ou déjà révoquée." });

        return Ok(new { ok = true, message = "Session déconnectée." });
    }

    [HttpPost("sessions/revoke-all")]
    public IActionResult RevokeAllSessions([FromBody] RevokeAllSessionsRequest? req)
    {
        var keepCurrent = req?.KeepCurrent ?? false;
        var clientIp = AuditService.GetClientIp(HttpContext);
        var actor = AuditService.GetActor(HttpContext, _auth);

        var (saved, revokedCount, newToken) = _auth.RevokeAllSessions(keepCurrent, HttpContext);

        _audit.Log("auth", "critical", "sessions_revoked_all", actor, clientIp,
            keepCurrent
                ? $"Secret de session régénéré : toutes les autres sessions ont été déconnectées ({revokedCount} révoquée(s))."
                : $"Secret de session régénéré : TOUTES les sessions ont été déconnectées instantanément ({revokedCount} révoquée(s)).",
            success: saved);

        if (!saved)
        {
            return StatusCode(StatusCodes.Status500InternalServerError, new
            {
                ok = false,
                message = "Sessions déconnectées, mais auth.json n'a pas pu être enregistré : elles pourraient redevenir valides au redémarrage. Vérifiez l'espace disque."
            });
        }

        return Ok(new
        {
            ok = true,
            revokedCount,
            keepCurrent,
            token = newToken,
            message = keepCurrent
                ? "Toutes les autres sessions ont été déconnectées."
                : "Toutes les sessions ont été révoquées instantanément."
        });
    }
}
