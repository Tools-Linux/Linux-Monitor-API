using Linux_Monitor_API.Services.Auth;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Auth;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly AuthService _auth;

    public AuthController(AuthService auth) => _auth = auth;

    [HttpGet("status")]
    public IActionResult Status()
    {
        var enabled = _auth.IsEnabled;
        var authenticated = !enabled || _auth.ValidateRequest(HttpContext);

        return Ok(new
        {
            enabled,
            authenticated,
            hasPassword = _auth.HasPassword,
            username = authenticated ? _auth.Username : null
        });
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest req)
    {
        var clientIp = GetClientIp();
        var (ok, rateLimited, message, token) = _auth.Authenticate(req.Username ?? "", req.Password ?? "", clientIp);

        if (rateLimited)
            return StatusCode(StatusCodes.Status429TooManyRequests, new { ok = false, message });

        if (!ok)
            return Unauthorized(new { ok = false, message });

        if (!string.IsNullOrEmpty(token))
            _auth.SetSessionCookie(HttpContext, token);

        return Ok(new
        {
            ok = true,
            message,
            token,
            username = _auth.Username
        });
    }

    [HttpPost("logout")]
    public IActionResult Logout()
    {
        _auth.ClearSessionCookie(HttpContext);
        return Ok(new { ok = true, message = "Déconnecté." });
    }

    [HttpPut("config")]
    public IActionResult UpdateConfig([FromBody] AuthConfigUpdateRequest req)
    {
        if (!_auth.ValidateRequest(HttpContext))
            return Unauthorized(new { ok = false, message = "Authentification requise." });

        var (ok, message, token) = _auth.UpdateConfig(req);
        if (!ok)
            return BadRequest(new { ok = false, message });

        if (!string.IsNullOrEmpty(token))
            _auth.SetSessionCookie(HttpContext, token);
        else
            _auth.ClearSessionCookie(HttpContext);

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

    private string GetClientIp()
    {
        var forwarded = HttpContext.Request.Headers["CF-Connecting-IP"].FirstOrDefault()
                        ?? HttpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault()?.Split(',')[0].Trim();
        return !string.IsNullOrWhiteSpace(forwarded)
            ? forwarded
            : HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }
}
