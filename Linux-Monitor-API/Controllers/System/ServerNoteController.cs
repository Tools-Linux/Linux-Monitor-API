using System.Text.Json;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Database;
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

public class OpsLogEntry
{
    public long Id { get; set; }
    public string Timestamp { get; set; } = "";
    public string Author { get; set; } = "";
    public string AuthorRole { get; set; } = "admin";
    public string Category { get; set; } = "note";
    public string Message { get; set; } = "";
    public bool SyncedDiscord { get; set; }
}

public class CreateOpsLogRequest
{
    public string Message { get; set; } = "";
    public string Category { get; set; } = "note";
    public bool NotifyDiscord { get; set; } = false;
}

[ApiController]
[Route("api/system/note")]
public class ServerNoteController : ControllerBase
{
    private const int MaxLength = 4000;
    private const int MaxEntryLength = 1500;
    private static readonly HashSet<string> AllowedCategories = new(StringComparer.OrdinalIgnoreCase)
    {
        "note", "maintenance", "incident", "deployment"
    };

    private static readonly object FileLock = new();
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _notePath;
    private readonly SqliteDb _db;
    private readonly AuditService _audit;
    private readonly AuthService _auth;
    private readonly DiscordAlertService _discord;

    public ServerNoteController(SqliteDb db, AuditService audit, AuthService auth, DiscordAlertService discord)
    {
        _db = db;
        _audit = audit;
        _auth = auth;
        _discord = discord;
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _notePath = Path.Combine(dataDir, "server-note.json");
    }

    [HttpGet]
    public IActionResult GetNote()
    {
        var pinned = ReadPinnedNote();
        var entries = ListEntriesInternal(50);
        return Ok(new
        {
            content = pinned.Content,
            updatedAt = pinned.UpdatedAt,
            entriesCount = entries.Count,
            latestEntry = entries.FirstOrDefault()
        });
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
            AuditService.GetActor(HttpContext, _auth),
            AuditService.GetClientIp(HttpContext),
            $"Bloc-notes enregistré ({text.Length} caractères).",
            true);

        return Ok(new { ok = true, message = "Note enregistrée.", note = payload });
    }

    [HttpGet("entries")]
    public IActionResult GetEntries([FromQuery] int limit = 60)
    {
        var safeLimit = Math.Clamp(limit, 1, 200);
        var entries = ListEntriesInternal(safeLimit);
        var pinned = ReadPinnedNote();
        return Ok(new
        {
            entries,
            pinned
        });
    }

    [HttpPost("entries")]
    public async Task<IActionResult> AddEntry([FromBody] CreateOpsLogRequest req, CancellationToken ct)
    {
        var message = (req.Message ?? "").Replace("\r\n", "\n").Trim();
        if (string.IsNullOrWhiteSpace(message))
            return BadRequest(new { ok = false, message = "Le message ne peut pas être vide." });

        if (message.Length > MaxEntryLength)
            return BadRequest(new { ok = false, message = $"Le message ne peut pas dépasser {MaxEntryLength} caractères." });

        var category = AllowedCategories.Contains(req.Category ?? "")
            ? req.Category!.Trim().ToLowerInvariant()
            : "note";

        var current = _auth.GetCurrentUser(HttpContext);
        var author = current?.Username ?? _auth.Username ?? "admin";
        var authorRole = current?.Role ?? PanelRoles.Admin;
        var now = DateTimeOffset.UtcNow;
        var syncedDiscord = false;

        if (req.NotifyDiscord)
        {
            var (catLabel, color) = category switch
            {
                "maintenance" => ("Maintenance", 0xF59E0B),
                "incident" => ("Incident", 0xEF4444),
                "deployment" => ("Déploiement", 0x10B981),
                _ => ("Note d'intervention", 0x3B82F6)
            };

            var (sentOk, _) = await _discord.SendModuleEmbedAsync(
                "Journal d'interventions",
                $"📝 {catLabel} — {author}",
                message,
                color,
                new object[]
                {
                    new { name = "Auteur", value = $"{author} ({PanelRoles.LabelFr(authorRole)})", inline = true },
                    new { name = "Catégorie", value = catLabel, inline = true }
                },
                overrideWebhookUrl: null,
                ct: ct);
            syncedDiscord = sentOk;
        }

        long id;
        using (var conn = _db.OpenConnection())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = @"
INSERT INTO ops_notes (ts, author, author_role, category, message, synced_discord)
VALUES ($ts, $author, $role, $cat, $msg, $disc);
SELECT last_insert_rowid();";
            cmd.Parameters.AddWithValue("$ts", now.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("$author", author);
            cmd.Parameters.AddWithValue("$role", authorRole);
            cmd.Parameters.AddWithValue("$cat", category);
            cmd.Parameters.AddWithValue("$msg", message);
            cmd.Parameters.AddWithValue("$disc", syncedDiscord ? 1 : 0);
            id = Convert.ToInt64(cmd.ExecuteScalar());
        }

        var entry = new OpsLogEntry
        {
            Id = id,
            Timestamp = now.ToString("O"),
            Author = author,
            AuthorRole = authorRole,
            Category = category,
            Message = message,
            SyncedDiscord = syncedDiscord
        };

        _audit.Log(
            "system",
            "info",
            "ops_log_added",
            author,
            AuditService.GetClientIp(HttpContext),
            $"Intervention [{category}] ajoutée{(syncedDiscord ? " + envoyée sur Discord" : "")}.",
            true);

        return Ok(new
        {
            ok = true,
            message = req.NotifyDiscord && !syncedDiscord
                ? "Note enregistrée (webhook Discord non configuré ou injoignable)."
                : syncedDiscord
                    ? "Note enregistrée et partagée sur Discord."
                    : "Note enregistrée.",
            entry
        });
    }

    [HttpDelete("entries/{id:long}")]
    public IActionResult DeleteEntry(long id)
    {
        var current = _auth.GetCurrentUser(HttpContext);
        var actor = current?.Username ?? _auth.Username ?? "admin";
        var isAdmin = current == null || current.Role == PanelRoles.Admin;

        using var conn = _db.OpenConnection();
        string? author;
        using (var check = conn.CreateCommand())
        {
            check.CommandText = "SELECT author FROM ops_notes WHERE id = $id LIMIT 1;";
            check.Parameters.AddWithValue("$id", id);
            author = check.ExecuteScalar()?.ToString();
        }

        if (string.IsNullOrEmpty(author))
            return NotFound(new { ok = false, message = "Note introuvable." });

        if (!isAdmin && !string.Equals(author, actor, StringComparison.OrdinalIgnoreCase))
            return StatusCode(StatusCodes.Status403Forbidden, new { ok = false, message = "Vous ne pouvez supprimer que vos propres notes." });

        using (var del = conn.CreateCommand())
        {
            del.CommandText = "DELETE FROM ops_notes WHERE id = $id;";
            del.Parameters.AddWithValue("$id", id);
            del.ExecuteNonQuery();
        }

        _audit.Log("system", "info", "ops_log_deleted", actor, AuditService.GetClientIp(HttpContext),
            $"Entrée #{id} du journal d'interventions supprimée.", true);

        return Ok(new { ok = true, message = "Entrée supprimée." });
    }

    private ServerNotePayload ReadPinnedNote()
    {
        lock (FileLock)
        {
            if (!System.IO.File.Exists(_notePath))
                return new ServerNotePayload();
            try
            {
                return JsonSerializer.Deserialize<ServerNotePayload>(
                    System.IO.File.ReadAllText(_notePath), JsonOpts) ?? new ServerNotePayload();
            }
            catch
            {
                return new ServerNotePayload();
            }
        }
    }

    private List<OpsLogEntry> ListEntriesInternal(int limit)
    {
        var list = new List<OpsLogEntry>();
        try
        {
            using var conn = _db.OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
SELECT id, ts, author, author_role, category, message, synced_discord
FROM ops_notes
ORDER BY ts DESC, id DESC
LIMIT $limit;";
            cmd.Parameters.AddWithValue("$limit", limit);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(new OpsLogEntry
                {
                    Id = r.GetInt64(0),
                    Timestamp = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)).ToString("O"),
                    Author = r.GetString(2),
                    AuthorRole = r.GetString(3),
                    Category = r.GetString(4),
                    Message = r.GetString(5),
                    SyncedDiscord = r.GetInt32(6) == 1
                });
            }
        }
        catch { }
        return list;
    }
}
