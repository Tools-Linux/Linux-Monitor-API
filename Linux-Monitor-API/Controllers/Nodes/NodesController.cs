using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.Nodes;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Nodes;

public class UpsertNodeRequest
{
    public string Name { get; set; } = "";
    public string Group { get; set; } = "Production";
    public string Url { get; set; } = "";
    public string? ApiKey { get; set; }
    public bool AllowInsecureTls { get; set; }
}

public class UpdateAgentConfigRequest
{
    public bool Enabled { get; set; }
    public string Permission { get; set; } = "readonly";
    public List<string>? AllowedMasterIps { get; set; }
}

[ApiController]
[Route("api/nodes")]
public class NodesController : ControllerBase
{
    private readonly NodesService _nodes;
    private readonly AuditService _audit;
    private readonly AuthService _auth;

    public NodesController(NodesService nodes, AuditService audit, AuthService auth)
    {
        _nodes = nodes;
        _audit = audit;
        _auth = auth;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] bool probe = true, CancellationToken ct = default)
    {
        var records = _nodes.GetAllRecords();
        if (!probe || records.Count == 0)
        {
            var quick = records.Select(n => new NodePublicSummary
            {
                Id = n.Id,
                Name = n.Name,
                Group = n.Group,
                Url = n.Url,
                AllowInsecureTls = n.AllowInsecureTls,
                HasApiKey = !string.IsNullOrEmpty(n.ApiKey),
                ApiKeyPreview = NodesService.MaskKey(n.ApiKey),
                CreatedAt = n.CreatedAt,
                Status = "unknown"
            }).ToList();
            return Ok(new { nodes = quick });
        }

        var tasks = records.Select(r => _nodes.ProbeNodeAsync(r, ct)).ToArray();
        var results = await Task.WhenAll(tasks);
        return Ok(new { nodes = results });
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] UpsertNodeRequest req, CancellationToken ct)
    {
        var (ok, message, node) = _nodes.AddNode(
            req.Name,
            req.Group,
            req.Url,
            req.ApiKey ?? "",
            req.AllowInsecureTls);

        if (!ok || node == null)
            return BadRequest(new { ok = false, message });

        _audit.Log(
            "nodes",
            "info",
            "Ajout d'un node distant",
            _auth.Username ?? "admin",
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "-",
            $"Node {node.Name} ({node.Url}) ajouté dans le groupe {node.Group}.",
            true);

        var summary = await _nodes.ProbeNodeAsync(node, ct);
        return Ok(new { ok = true, message, node = summary });
    }

    [HttpPut("{id}")]
    public async Task<IActionResult> Update(string id, [FromBody] UpsertNodeRequest req, CancellationToken ct)
    {
        var (ok, message, node) = _nodes.UpdateNode(
            id,
            req.Name,
            req.Group,
            req.Url,
            req.ApiKey,
            req.AllowInsecureTls);

        if (!ok || node == null)
            return BadRequest(new { ok = false, message });

        _audit.Log(
            "nodes",
            "info",
            "Modification d'un node distant",
            _auth.Username ?? "admin",
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "-",
            $"Node {node.Name} ({node.Url}) mis à jour.",
            true);

        var summary = await _nodes.ProbeNodeAsync(node, ct);
        return Ok(new { ok = true, message, node = summary });
    }

    [HttpDelete("{id}")]
    public IActionResult Delete(string id)
    {
        var (ok, message) = _nodes.DeleteNode(id);
        if (!ok)
            return NotFound(new { ok = false, message });

        _audit.Log(
            "nodes",
            "warn",
            "Suppression d'un node distant",
            _auth.Username ?? "admin",
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "-",
            message,
            true);

        return Ok(new { ok = true, message });
    }

    [HttpPost("{id}/test")]
    public async Task<IActionResult> TestNode(string id, CancellationToken ct)
    {
        var node = _nodes.GetRecordById(id);
        if (node == null)
            return NotFound(new { ok = false, message = "Node introuvable." });

        var summary = await _nodes.ProbeNodeAsync(node, ct);
        return Ok(new
        {
            ok = summary.Status == "online",
            message = summary.Status == "online"
                ? $"Connexion réussie à {summary.Hostname ?? node.Name} ({summary.LatencyMs} ms)."
                : summary.Error ?? "Serveur injoignable.",
            node = summary
        });
    }

    // -------------------------------------------------------------------------
    // Configuration Mode Agent sur CETTE machine
    // -------------------------------------------------------------------------
    [HttpGet("agent")]
    public IActionResult GetAgentConfig()
    {
        return Ok(_nodes.GetAgentPublicConfig());
    }

    [HttpPut("agent")]
    public IActionResult UpdateAgentConfig([FromBody] UpdateAgentConfigRequest req)
    {
        var (ok, message, generatedKey) = _nodes.UpdateAgentConfig(req.Enabled, req.Permission, req.AllowedMasterIps);
        if (!ok)
            return BadRequest(new { ok = false, message });

        _audit.Log(
            "security",
            "warn",
            "Configuration Mode Node Agent",
            _auth.Username ?? "admin",
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "-",
            message,
            ok);

        return Ok(new
        {
            ok,
            message,
            generatedKey,
            agent = _nodes.GetAgentPublicConfig()
        });
    }

    [HttpPost("agent/rotate-key")]
    public IActionResult RotateAgentKey()
    {
        var newKey = _nodes.RotateAgentKey();
        _audit.Log(
            "security",
            "warn",
            "Rotation de la clé API Node Agent",
            _auth.Username ?? "admin",
            HttpContext.Connection.RemoteIpAddress?.ToString() ?? "-",
            "Une nouvelle clé X-Node-Api-Key a été générée ; l'ancienne clé est immédiatement révoquée.",
            true);

        return Ok(new
        {
            ok = true,
            message = "Nouvelle clé API Node générée. Copiez-la maintenant : elle ne sera plus réaffichée.",
            apiKey = newKey,
            agent = _nodes.GetAgentPublicConfig()
        });
    }
}
