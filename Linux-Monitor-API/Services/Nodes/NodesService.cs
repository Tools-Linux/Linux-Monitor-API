using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Linux_Monitor_API.Services.Nodes;

public class AgentActiveConnection
{
    public string MasterIp { get; set; } = "";
    public string MasterHost { get; set; } = "";
    public string Permission { get; set; } = "readonly";
    public string FirstSeenAt { get; set; } = "";
    public string LastSeenAt { get; set; } = "";
    public long LastSeenUnix { get; set; }
    public int RequestCount { get; set; }
    public string LastEndpoint { get; set; } = "";
}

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
    /// <summary>"readonly" (GET/HEAD uniquement sur métriques) ou "full" (contrôle complet).</summary>
    public string Permission { get; set; } = "readonly";
    /// <summary>Liste optionnelle d'IPs Master autorisées (séparées par virgules). Vide = toutes IPs avec clé valide.</summary>
    public List<string> AllowedMasterIps { get; set; } = [];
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
    public string? ApiLatestVersion { get; set; }
    public bool ApiUpdateAvailable { get; set; }
    public string? DashboardVersion { get; set; }
    public bool DashboardUpdateAvailable { get; set; }
    public int? AptPendingCount { get; set; }
    public int? AptSecurityCount { get; set; }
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
    RateLimited,
    IpNotAllowed,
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
    private readonly ConcurrentDictionary<string, AgentActiveConnection> _activeMasterConnections = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (int Failures, DateTimeOffset LockedUntil)> _keyFailures = new(StringComparer.OrdinalIgnoreCase);

    private const int MaxKeyFailures = 5;
    private static readonly TimeSpan KeyLockoutDuration = TimeSpan.FromMinutes(10);

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly HttpClient SecureClient = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromSeconds(4),
        AllowAutoRedirect = false, // Anti-SSRF : ne jamais suivre un redirect 3xx d'un node compromis
        UseCookies = false
    })
    {
        Timeout = TimeSpan.FromSeconds(20)
    };

    private static readonly HttpClient InsecureClient = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromSeconds(4),
        AllowAutoRedirect = false,
        UseCookies = false,
        SslOptions = new System.Net.Security.SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, _, _, _) => true
        }
    })
    {
        Timeout = TimeSpan.FromSeconds(20)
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
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var active = _activeMasterConnections.Values
            .Where(c => nowUnix - c.LastSeenUnix <= 300) // 5 minutes
            .OrderByDescending(c => c.LastSeenUnix)
            .Select(c => new
            {
                masterIp = c.MasterIp,
                masterHost = c.MasterHost,
                permission = c.Permission,
                firstSeenAt = c.FirstSeenAt,
                lastSeenAt = c.LastSeenAt,
                secondsAgo = Math.Max(0, (int)(nowUnix - c.LastSeenUnix)),
                requestCount = c.RequestCount,
                lastEndpoint = c.LastEndpoint
            })
            .ToList();

        lock (_lock)
        {
            return new
            {
                enabled = _agent.Enabled,
                permission = _agent.Permission,
                allowedMasterIps = _agent.AllowedMasterIps ?? [],
                hasKey = !string.IsNullOrEmpty(_agent.ApiKeyHash),
                apiKeyPreview = _agent.ApiKeyPreview,
                updatedAt = _agent.UpdatedAt,
                activeConnections = active
            };
        }
    }

    public (bool Ok, string Message, string? GeneratedKey) UpdateAgentConfig(
        bool enabled,
        string? permission,
        IEnumerable<string>? allowedMasterIps = null)
    {
        var perm = string.Equals(permission, "full", StringComparison.OrdinalIgnoreCase) ? "full" : "readonly";
        string? generatedKey = null;

        List<string>? sanitizedIps = null;
        if (allowedMasterIps != null)
        {
            sanitizedIps = [];
            foreach (var raw in allowedMasterIps)
            {
                var trimmed = (raw ?? "").Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;
                if (!IPAddress.TryParse(trimmed, out var parsedIp))
                    return (false, $"Adresse IP Master invalide : {trimmed}", null);
                var normalized = NormalizeIp(parsedIp);
                if (!sanitizedIps.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                    sanitizedIps.Add(normalized);
            }
        }

        lock (_lock)
        {
            _agent.Enabled = enabled;
            _agent.Permission = perm;
            if (sanitizedIps != null)
            {
                _agent.AllowedMasterIps = sanitizedIps;
            }
            if (!enabled)
            {
                _activeMasterConnections.Clear();
            }
            if (enabled && string.IsNullOrEmpty(_agent.ApiKeyHash))
            {
                generatedKey = CreateNewKeyLocked();
            }
            _agent.UpdatedAt = DateTime.UtcNow.ToString("O");
            SaveAgentLocked();
        }

        return (true,
            enabled
                ? $"Mode Node Agent activé ({(perm == "full" ? "Contrôle complet" : "Lecture seule stricte")})."
                : "Mode Node Agent désactivé.",
            generatedKey);
    }

    public string RotateAgentKey()
    {
        lock (_lock)
        {
            var key = CreateNewKeyLocked();
            _agent.UpdatedAt = DateTime.UtcNow.ToString("O");
            _activeMasterConnections.Clear();
            SaveAgentLocked();
            return key;
        }
    }

    /// <summary>
    /// En mode « readonly », seules les métriques système non sensibles en GET/HEAD sont autorisées.
    /// Les journaux, logs comptes, audit, webhooks Discord, dossiers du disque, modules, sauvegardes et actions sont bloqués.
    /// </summary>
    public static bool IsReadOnlyAllowedPath(PathString path)
    {
        var p = (path.Value ?? "").TrimEnd('/').ToLowerInvariant();
        return p is "/api/health"
            or "/api/version"
            or "/api/dashboard"
            or "/api/cpu"
            or "/api/memory"
            or "/api/disk"
            or "/api/disk/prediction"
            or "/api/gpu"
            or "/api/information"
            or "/api/processes"
            or "/api/services"
            or "/api/history"
            or "/api/updates"
            or "/api/network"
            or "/api/network/ddos"
            or "/api/network/ping"
            or "/api/system/note";
    }

    public (NodeKeyValidationResult Result, string Permission) ValidateIncomingAgentKey(
        string? providedKey,
        string httpMethod,
        PathString path,
        string clientIp)
    {
        if (string.IsNullOrWhiteSpace(providedKey))
            return (NodeKeyValidationResult.NoHeader, "readonly");

        var normIp = NormalizeIpString(clientIp);
        if (_keyFailures.TryGetValue(normIp, out var failState) && failState.LockedUntil > DateTimeOffset.UtcNow)
            return (NodeKeyValidationResult.RateLimited, "readonly");

        bool enabled;
        string storedHash;
        string permission;
        List<string> allowedIps;
        lock (_lock)
        {
            enabled = _agent.Enabled;
            storedHash = _agent.ApiKeyHash;
            permission = _agent.Permission;
            allowedIps = _agent.AllowedMasterIps?.ToList() ?? [];
        }

        if (!enabled || string.IsNullOrEmpty(storedHash))
            return (NodeKeyValidationResult.Disabled, permission);

        // Vérifier la liste blanche d'IPs Master si configurée (bloque même avec une clé volée)
        if (allowedIps.Count > 0 && !allowedIps.Contains(normIp, StringComparer.OrdinalIgnoreCase))
        {
            return (NodeKeyValidationResult.IpNotAllowed, permission);
        }

        var incomingHash = ComputeSha256Hex(providedKey.Trim());
        var a = Encoding.UTF8.GetBytes(incomingHash);
        var b = Encoding.UTF8.GetBytes(storedHash);
        if (a.Length != b.Length || !CryptographicOperations.FixedTimeEquals(a, b))
        {
            RecordKeyFailure(normIp);
            return (NodeKeyValidationResult.Invalid, permission);
        }

        _keyFailures.TryRemove(normIp, out _);

        var isFull = string.Equals(permission, "full", StringComparison.OrdinalIgnoreCase);
        if (!isFull)
        {
            var isReadOnlyMethod = HttpMethods.IsGet(httpMethod) || HttpMethods.IsHead(httpMethod);
            if (!isReadOnlyMethod || !IsReadOnlyAllowedPath(path))
                return (NodeKeyValidationResult.ReadOnlyBlocked, permission);
        }

        return (NodeKeyValidationResult.Allowed, permission);
    }

    private void RecordKeyFailure(string normIp)
    {
        _keyFailures.AddOrUpdate(
            normIp,
            _ => (1, DateTimeOffset.MinValue),
            (_, cur) =>
            {
                var nextCount = cur.LockedUntil > DateTimeOffset.UtcNow ? cur.Failures : cur.Failures + 1;
                var lockUntil = nextCount >= MaxKeyFailures
                    ? DateTimeOffset.UtcNow.Add(KeyLockoutDuration)
                    : DateTimeOffset.MinValue;
                return (nextCount, lockUntil);
            });
    }

    private static string NormalizeIp(IPAddress ip) =>
        ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString();

    private static string NormalizeIpString(string? ip)
    {
        var raw = (ip ?? "").Trim();
        return IPAddress.TryParse(raw, out var parsed) ? NormalizeIp(parsed) : raw;
    }

    public static string SanitizeHostLabel(string? raw, string fallback)
    {
        if (string.IsNullOrWhiteSpace(raw)) return fallback;
        var sb = new StringBuilder(Math.Min(raw.Length, 64));
        foreach (var ch in raw.Trim())
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                sb.Append(ch);
                if (sb.Length >= 64) break;
            }
        }
        return sb.Length > 0 ? sb.ToString() : fallback;
    }

    /// <summary>
    /// Enregistre une connexion Master active. Retourne true s'il s'agit d'une nouvelle session Master (pour journal d'audit).
    /// </summary>
    public bool RecordMasterConnection(string ip, string? masterHost, string endpoint, string permission)
    {
        var cleanIp = NormalizeIpString(ip);
        if (string.IsNullOrEmpty(cleanIp)) cleanIp = "inconnu";
        var cleanHost = SanitizeHostLabel(masterHost, cleanIp);

        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");
        var nowUnix = now.ToUnixTimeSeconds();
        var key = $"{cleanIp}|{cleanHost}";
        var isNewConnection = false;

        _activeMasterConnections.AddOrUpdate(
            key,
            _ =>
            {
                isNewConnection = true;
                return new AgentActiveConnection
                {
                    MasterIp = cleanIp,
                    MasterHost = cleanHost,
                    Permission = permission,
                    FirstSeenAt = nowIso,
                    LastSeenAt = nowIso,
                    LastSeenUnix = nowUnix,
                    RequestCount = 1,
                    LastEndpoint = endpoint
                };
            },
            (_, existing) =>
            {
                if (nowUnix - existing.LastSeenUnix > 600)
                {
                    isNewConnection = true;
                    existing.FirstSeenAt = nowIso;
                }
                existing.Permission = permission;
                existing.LastSeenAt = nowIso;
                existing.LastSeenUnix = nowUnix;
                existing.RequestCount++;
                existing.LastEndpoint = endpoint;
                return existing;
            });

        // Nettoyage des entrées expirées (> 15 min)
        if (_activeMasterConnections.Count > 20)
        {
            foreach (var kv in _activeMasterConnections)
            {
                if (nowUnix - kv.Value.LastSeenUnix > 900)
                    _activeMasterConnections.TryRemove(kv.Key, out _);
            }
        }

        return isNewConnection;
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
            req.Headers.Add("X-Master-Host", Environment.MachineName);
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

            // Optional lightweight version & apt updates fetch (works in readonly mode too)
            try
            {
                using var vReq = new HttpRequestMessage(HttpMethod.Get, $"{node.Url}/api/version");
                vReq.Headers.Add("X-Node-Api-Key", node.ApiKey);
                vReq.Headers.Add("X-Master-Host", Environment.MachineName);
                using var vResp = await client.SendAsync(vReq, cts.Token);
                if (vResp.IsSuccessStatusCode)
                {
                    var vJson = await vResp.Content.ReadAsStringAsync(cts.Token);
                    using var vDoc = JsonDocument.Parse(vJson);
                    if (vDoc.RootElement.TryGetProperty("api", out var apiEl))
                    {
                        summary.ApiVersion = TryGetString(apiEl, "current");
                        summary.ApiLatestVersion = TryGetString(apiEl, "latest");
                        summary.ApiUpdateAvailable = apiEl.TryGetProperty("updateAvailable", out var ua) && ua.ValueKind == JsonValueKind.True;
                    }
                    if (vDoc.RootElement.TryGetProperty("dashboard", out var dashEl))
                    {
                        summary.DashboardVersion = TryGetString(dashEl, "current");
                        summary.DashboardUpdateAvailable = dashEl.TryGetProperty("updateAvailable", out var dua) && dua.ValueKind == JsonValueKind.True;
                    }
                }
            }
            catch
            {
                // Non-blocking
            }

            try
            {
                using var uReq = new HttpRequestMessage(HttpMethod.Get, $"{node.Url}/api/updates");
                uReq.Headers.Add("X-Node-Api-Key", node.ApiKey);
                uReq.Headers.Add("X-Master-Host", Environment.MachineName);
                using var uResp = await client.SendAsync(uReq, cts.Token);
                if (uResp.IsSuccessStatusCode)
                {
                    var uJson = await uResp.Content.ReadAsStringAsync(cts.Token);
                    using var uDoc = JsonDocument.Parse(uJson);
                    summary.AptPendingCount = TryGetInt(uDoc.RootElement, "totalCount");
                    summary.AptSecurityCount = TryGetInt(uDoc.RootElement, "securityCount");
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
        if (host is "169.254.169.254" or "169.254.170.2" or "metadata.google.internal" or "0.0.0.0" or "[fd00:ec2::254]")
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
