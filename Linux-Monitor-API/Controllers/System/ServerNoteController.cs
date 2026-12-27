using System.Text.Json;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.SystemInfo;

public class ServerNotePayload
{
    public string Content { get; set; } = "";
    public string UpdatedAt { get; set; } = "";
}

public class UpdateServerNoteRequest
{
    public string Content { get; set; } = "";
}

[ApiController]
[Route("api/system/note")]
public class ServerNoteController : ControllerBase
{
    private const int MaxLength = 4000;
    private static readonly object FileLock = new();
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _notePath;
    private readonly AuditService _audit;
    private readonly AuthService _auth;

    public ServerNoteController(AuditService audit, AuthService auth)
    {
        _audit = audit;
        _auth = auth;
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _notePath = Path.Combine(dataDir, "server-note.json");
    }

    [HttpGet]
    public IActionResult GetNote()
    {
        lock (FileLock)
        {
            if (!System.IO.File.Exists(_notePath))
                return Ok(new ServerNotePayload { Content = "", UpdatedAt = "" });

            try
            {
                var data = JsonSerializer.Deserialize<ServerNotePayload>(
                    System.IO.File.ReadAllText(_notePath),
                    JsonOpts);
                return Ok(data ?? new ServerNotePayload());
            }
            catch
            {
                return Ok(new ServerNotePayload());
            }
        }
    }

    [HttpPut]
    public IActionResult SaveNote([FromBody] UpdateServerNoteRequest req)
    {
        var text = (req.Content ?? "").Replace("\r\n", "\n");
        if (text.Length > MaxLength)
            return BadRequest(new { ok = false, message = $"La note ne peut pas dépasser {MaxLength} caractères." });

        var payload = new ServerNotePayload
        {
            Content = text,
            UpdatedAt = DateTime.UtcNow.ToString("O")
        };

        lock (FileLock)
        {
            var tmp = _notePath + ".tmp";
            System.IO.File.WriteAllText(tmp, JsonSerializer.Serialize(payload, JsonOpts));
            if (OperatingSystem.IsLinux())
            {
                try { System.IO.File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
                catch { /* ignore */ }
            }
            System.IO.File.Move(tmp, _notePath, overwrite: true);
        }

        _audit.Log(
            "system",
            "info",
            "Bloc-notes serveur mis à jour",
            _auth.Username ?? "admin",
            AuditService.GetClientIp(HttpContext),
            $"Bloc-notes enregistré ({text.Length} caractères).",
            true);

        return Ok(new { ok = true, message = "Note enregistrée.", note = payload });
    }
}
