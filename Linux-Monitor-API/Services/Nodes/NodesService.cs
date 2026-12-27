using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Linux_Monitor_API.Services.Nodes;

public class NodeRecord
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Group { get; set; } = "Production";
    public string Url { get; set; } = "";
    public string ApiKey { get; set; } = "";
    public bool AllowInsecureTls { get; set; }
    public string CreatedAt { get; set; } = "";
}

public class NodeAgentConfig
{
    public bool Enabled { get; set; }
    /// <summary>"readonly" (GET/HEAD uniquement) ou "full" (contrôle complet).</summary>
    public string Permission { get; set; } = "readonly";
    public string ApiKeyHash { get; set; } = "";
    public string ApiKeyPreview { get; set; } = "";
    public string UpdatedAt { get; set; } = "";
}

public class NodePublicSummary
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Group { get; set; } = "Production";
    public string Url { get; set; } = "";
    public bool AllowInsecureTls { get; set; }
    public bool HasApiKey { get; set; }
    public string ApiKeyPreview { get; set; } = "";
    public string CreatedAt { get; set; } = "";

    // Live probe fields
    public string Status { get; set; } = "unknown"; // online | offline | unauthorized | forbidden | unknown
    public string? Error { get; set; }
    public int? LatencyMs { get; set; }
    public string? Hostname { get; set; }
    public string? Os { get; set; }
    public string? ApiVersion { get; set; }
    public double? CpuUsage { get; set; }
    public double? MemoryUsage { get; set; }
    public double? DiskUsage { get; set; }
    public int? CoreCount { get; set; }
    public string CheckedAt { get; set; } = "";
}

public enum NodeKeyValidationResult
{
    NoHeader,
    Disabled,
    Invalid,
    ReadOnlyBlocked,
    Allowed
}

public class NodesService
{
    private readonly string _nodesPath;
    private readonly string _agentPath;
    private readonly object _lock = new();
    private List<NodeRecord> _nodes = [];
    private NodeAgentConfig _agent = new();

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly HttpClient SecureClient = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromSeconds(4)
    })
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    private static readonly HttpClient InsecureClient = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromSeconds(4),
        SslOptions = new System.Net.Security.SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, _, _, _) => true
        }
    })
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    public NodesService()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                      ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dataDir);
        _nodesPath = Path.Combine(dataDir, "nodes.json");
        _agentPath = Path.Combine(dataDir, "node-agent.json");
        Load();
    }

    public HttpClient GetHttpClient(bool allowInsecureTls) =>
        allowInsecureTls ? InsecureClient : SecureClient;

    public List<NodeRecord> GetAllRecords()
    {
        lock (_lock)
        {
            return _nodes.Select(CloneRecord).ToList();
        }
    }

    public NodeRecord? GetRecordById(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        lock (_lock)
        {
            var found = _nodes.FirstOrDefault(n => string.Equals(n.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
            return found != null ? CloneRecord(found) : null;
        }
    }

    public (bool Ok, string Message, NodeRecord? Node) AddNode(
        string name,
        string group,
        string url,
        string apiKey,
        bool allowInsecureTls)
    {
        var cleanName = (name ?? "").Trim();
        if (cleanName.Length is < 1 or > 64)
            return (false, "Le nom du node doit contenir entre 1 et 64 caractères.", null);

        var (urlOk, normalizedUrl, urlErr) = ValidateNodeUrl(url);
        if (!urlOk)
            return (false, urlErr, null);

        var cleanKey = (apiKey ?? "").Trim();
        if (cleanKey.Length < 12)
            return (false, "La clé API du node est requise (minimum 12 caractères).", null);

        var cleanGroup = string.IsNullOrWhiteSpace(group) ? "Production" : group.Trim();
        if (cleanGroup.Length > 32) cleanGroup = cleanGroup[..32];

        var record = new NodeRecord
        {
            Id = "node-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(5)).ToLowerInvariant(),
            Name = cleanName,
            Group = cleanGroup,
            Url = normalizedUrl,
            ApiKey = cleanKey,
            AllowInsecureTls = allowInsecureTls,
            CreatedAt = DateTime.UtcNow.ToString("O")
        };

        lock (_lock)
        {
            if (_nodes.Count >= 50)
                return (false, "Limite maximale atteinte (50 nodes par serveur Master).", null);
            _nodes.Add(record);
            SaveNodesLocked();
        }

        return (true, $"Node « {cleanName} » ajouté.", CloneRecord(record));
    }

    public (bool Ok, string Message, NodeRecord? Node) UpdateNode(
        string id,
        string name,
        string group,
        string url,
        string? apiKey,
        bool allowInsecureTls)
    {
        var cleanName = (name ?? "").Trim();
        if (cleanName.Length is < 1 or > 64)
            return (false, "Le nom du node doit contenir entre 1 et 64 caractères.", null);

        var (urlOk, normalizedUrl, urlErr) = ValidateNodeUrl(url);
        if (!urlOk)
            return (false, urlErr, null);

        var cleanGroup = string.IsNullOrWhiteSpace(group) ? "Production" : group.Trim();
        if (cleanGroup.Length > 32) cleanGroup = cleanGroup[..32];

        lock (_lock)
        {
            var existing = _nodes.FirstOrDefault(n => string.Equals(n.Id, id, StringComparison.OrdinalIgnoreCase));
            if (existing == null)
                return (false, "Node introuvable.", null);

            existing.Name = cleanName;
            existing.Group = cleanGroup;
            existing.Url = normalizedUrl;
            existing.AllowInsecureTls = allowInsecureTls;
            if (!string.IsNullOrWhiteSpace(apiKey))
            {
                var k = apiKey.Trim();
                if (k.Length < 12)
                    return (false, "La nouvelle clé API doit contenir au moins 12 caractères.", null);
                existing.ApiKey = k;
            }

            SaveNodesLocked();
            return (true, $"Node « {cleanName} » mis à jour.", CloneRecord(existing));
        }
    }

    public (bool Ok, string Message) DeleteNode(string id)
    {
        lock (_lock)
        {
            var idx = _nodes.FindIndex(n => string.Equals(n.Id, id, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
                return (false, "Node introuvable.");

            var name = _nodes[idx].Name;
            _nodes.RemoveAt(idx);
            SaveNodesLocked();
            return (true, $"Node « {name} » supprimé.");
        }
    }

    // -------------------------------------------------------------------------
    // Mode Agent (permet à un serveur Master d'interroger CETTE machine)
    // -------------------------------------------------------------------------
    public object GetAgentPublicConfig()
    {
        lock (_lock)
        {
            return new
            {
                enabled = _agent.Enabled,
                permission = _agent.Permission,
                hasKey = !string.IsNullOrEmpty(_agent.ApiKeyHash),
                apiKeyPreview = _agent.ApiKeyPreview,
                updatedAt = _agent.UpdatedAt
            };
        }
    }

    public (bool Ok, string Message, string? GeneratedKey) UpdateAgentConfig(bool enabled, string? permission)
    {
        var perm = string.Equals(permission, "full", StringComparison.OrdinalIgnoreCase) ? "full" : "readonly";
        string? generatedKey = null;

        lock (_lock)
        {
            _agent.Enabled = enabled;
            _agent.Permission = perm;
            if (enabled && string.IsNullOrEmpty(_agent.ApiKeyHash))
            {
                generatedKey = CreateNewKeyLocked();
            }
            _agent.UpdatedAt = DateTime.UtcNow.ToString("O");
            SaveAgentLocked();
        }

        return (true,
            enabled
                ? $"Mode Node Agent activé ({(perm == "full" ? "Contrôle complet" : "Lecture seule")})."
                : "Mode Node Agent désactivé.",
            generatedKey);
    }

    public string RotateAgentKey()
    {
        lock (_lock)
        {
            var key = CreateNewKeyLocked();
            _agent.UpdatedAt = DateTime.UtcNow.ToString("O");
            SaveAgentLocked();
            return key;
        }
    }

    public NodeKeyValidationResult ValidateIncomingAgentKey(string? providedKey, string httpMethod)
    {
        if (string.IsNullOrWhiteSpace(providedKey))
            return NodeKeyValidationResult.NoHeader;

        bool enabled;
        string storedHash;
        string permission;
        lock (_lock)
        {
            enabled = _agent.Enabled;
            storedHash = _agent.ApiKeyHash;
            permission = _agent.Permission;
        }

        if (!enabled || string.IsNullOrEmpty(storedHash))
            return NodeKeyValidationResult.Disabled;

        var incomingHash = ComputeSha256Hex(providedKey.Trim());
        var a = Encoding.UTF8.GetBytes(incomingHash);
        var b = Encoding.UTF8.GetBytes(storedHash);
        if (a.Length != b.Length || !CryptographicOperations.FixedTimeEquals(a, b))
            return NodeKeyValidationResult.Invalid;

        var isReadOnlyMethod = HttpMethods.IsGet(httpMethod) || HttpMethods.IsHead(httpMethod);
        if (!isReadOnlyMethod && !string.Equals(permission, "full", StringComparison.OrdinalIgnoreCase))
            return NodeKeyValidationResult.ReadOnlyBlocked;

        return NodeKeyValidationResult.Allowed;
    }

    // -------------------------------------------------------------------------
    // Sondage temps réel d'un Node distant
    // -------------------------------------------------------------------------
    public async Task<NodePublicSummary> ProbeNodeAsync(NodeRecord node, CancellationToken ct = default)
    {
        var summary = new NodePublicSummary
        {
            Id = node.Id,
            Name = node.Name,
            Group = node.Group,
            Url = node.Url,
            AllowInsecureTls = node.AllowInsecureTls,
            HasApiKey = !string.IsNullOrEmpty(node.ApiKey),
            ApiKeyPreview = MaskKey(node.ApiKey),
            CreatedAt = node.CreatedAt,
            CheckedAt = DateTime.UtcNow.ToString("O")
        };

        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(4));

            var client = GetHttpClient(node.AllowInsecureTls);
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{node.Url}/api/dashboard");
            req.Headers.Add("X-Node-Api-Key", node.ApiKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await client.SendAsync(req, cts.Token);
            sw.Stop();
            summary.LatencyMs = (int)sw.ElapsedMilliseconds;

            if (resp.StatusCode == HttpStatusCode.Unauthorized)
            {
                summary.Status = "unauthorized";
                summary.Error = "Clé API invalide ou Mode Node Agent désactivé sur ce serveur.";
                return summary;
            }
            if (resp.StatusCode == HttpStatusCode.Forbidden)
            {
                summary.Status = "forbidden";
                summary.Error = "Accès refusé par le serveur distant.";
                return summary;
            }
            if (!resp.IsSuccessStatusCode)
            {
                summary.Status = "offline";
                summary.Error = $"HTTP {(int)resp.StatusCode}";
                return summary;
            }

            var json = await resp.Content.ReadAsStringAsync(cts.Token);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            if (root.TryGetProperty("cpu", out var cpu))
            {
                summary.CpuUsage = TryGetDouble(cpu, "usage");
                summary.Hostname = TryGetString(cpu, "host");
                summary.Os = TryGetString(cpu, "os");
                summary.CoreCount = TryGetInt(cpu, "core");
            }
            if (root.TryGetProperty("memory", out var mem))
            {
                summary.MemoryUsage = TryGetDouble(mem, "usage") ?? TryGetDouble(mem, "usagePercent");
            }
            if (root.TryGetProperty("disk", out var disk))
            {
                summary.DiskUsage = TryGetDouble(disk, "usage");
            }

            // Optional lightweight version fetch
            try
            {
                using var vReq = new HttpRequestMessage(HttpMethod.Get, $"{node.Url}/api/version");
                vReq.Headers.Add("X-Node-Api-Key", node.ApiKey);
                using var vResp = await client.SendAsync(vReq, cts.Token);
                if (vResp.IsSuccessStatusCode)
                {
                    var vJson = await vResp.Content.ReadAsStringAsync(cts.Token);
                    using var vDoc = JsonDocument.Parse(vJson);
                    if (vDoc.RootElement.TryGetProperty("api", out var apiEl))
                    {
                        summary.ApiVersion = TryGetString(apiEl, "current");
                    }
                }
            }
            catch
            {
                // Non-blocking
            }

            summary.Status = "online";
            return summary;
        }
        catch (TaskCanceledException)
        {
            summary.Status = "offline";
            summary.Error = "Délai dépassé (serveur injoignable).";
            return summary;
        }
        catch (Exception ex)
        {
            summary.Status = "offline";
            summary.Error = ex.Message.Length > 140 ? ex.Message[..140] : ex.Message;
            return summary;
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------
    public static (bool Ok, string Normalized, string Error) ValidateNodeUrl(string? rawUrl)
    {
        var trimmed = (rawUrl ?? "").Trim().TrimEnd('/');
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return (false, "", "URL invalide (exemple : http://192.168.1.50:5000 ou https://node.domaine.fr).");

        if (uri.Scheme is not ("http" or "https"))
            return (false, "", "Seuls les protocoles http:// et https:// sont autorisés.");

        if (!string.IsNullOrEmpty(uri.UserInfo))
            return (false, "", "Les identifiants intégrés dans l'URL ne sont pas autorisés.");

        var host = uri.Host.ToLowerInvariant();
        if (host == "169.254.169.254" || host == "metadata.google.internal")
            return (false, "", "Adresse cible interdite par la politique de sécurité.");

        var normalized = $"{uri.Scheme}://{uri.Authority}{uri.AbsolutePath}".TrimEnd('/');
        return (true, normalized, "");
    }

    private string CreateNewKeyLocked()
    {
        var key = "lmn_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(28)).ToLowerInvariant();
        _agent.ApiKeyHash = ComputeSha256Hex(key);
        _agent.ApiKeyPreview = MaskKey(key);
        return key;
    }

    private static string ComputeSha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static string MaskKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return "";
        return key.Length <= 10 ? "••••••••" : $"{key[..8]}••••{key[^4..]}";
    }

    private static NodeRecord CloneRecord(NodeRecord n) => new()
    {
        Id = n.Id,
        Name = n.Name,
        Group = n.Group,
        Url = n.Url,
        ApiKey = n.ApiKey,
        AllowInsecureTls = n.AllowInsecureTls,
        CreatedAt = n.CreatedAt
    };

    private static double? TryGetDouble(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number ? Math.Round(v.GetDouble(), 1) : null;

    private static int? TryGetInt(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : null;

    private static string? TryGetString(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private void Load()
    {
        try
        {
            if (File.Exists(_nodesPath))
            {
                var loaded = JsonSerializer.Deserialize<List<NodeRecord>>(File.ReadAllText(_nodesPath), JsonOpts);
                if (loaded != null) _nodes = loaded;
            }
        }
        catch
        {
            _nodes = [];
        }

        try
        {
            if (File.Exists(_agentPath))
            {
                var loaded = JsonSerializer.Deserialize<NodeAgentConfig>(File.ReadAllText(_agentPath), JsonOpts);
                if (loaded != null) _agent = loaded;
            }
        }
        catch
        {
            _agent = new NodeAgentConfig();
        }
    }

    private void SaveNodesLocked()
    {
        var json = JsonSerializer.Serialize(_nodes, JsonOpts);
        WritePrivateFile(_nodesPath, json);
    }

    private void SaveAgentLocked()
    {
        var json = JsonSerializer.Serialize(_agent, JsonOpts);
        WritePrivateFile(_agentPath, json);
    }

    private static void WritePrivateFile(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content);
        if (OperatingSystem.IsLinux())
        {
            try
            {
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch
            {
                // Ignore if filesystem does not support chmod
            }
        }
        File.Move(tmp, path, overwrite: true);
    }
}
