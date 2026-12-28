using System.Net.Http.Headers;
using System.Text.Json;
using Linux_Monitor_API.Services.Nodes;

namespace Linux_Monitor_API.Services.Nodes;

/// <summary>
/// Proxy transparent Option B (Master → Node distant) :
/// Si la requête /api/* porte l'en-tête X-Target-Node (et que l'utilisateur est authentifié sur le Master),
/// le Master relaie la requête vers le node cible avec sa clé secrète X-Node-Api-Key (jamais exposée au navigateur).
/// </summary>
public static class NodeProxyHandler
{
    public static bool IsMasterOnlyPath(PathString path) =>
        path.StartsWithSegments("/api/auth", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWithSegments("/api/admin", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWithSegments("/api/setup", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWithSegments("/api/nodes", StringComparison.OrdinalIgnoreCase);

    public static async Task<bool> TryProxyAsync(HttpContext context, NodesService nodes)
    {
        var path = context.Request.Path;
        if (!path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase) || IsMasterOnlyPath(path))
            return false;

        if (!context.Request.Headers.TryGetValue("X-Target-Node", out var targetValues))
            return false;

        var targetId = targetValues.FirstOrDefault()?.Trim();
        if (string.IsNullOrEmpty(targetId) || string.Equals(targetId, "local", StringComparison.OrdinalIgnoreCase))
            return false;

        // Anti-boucle & anti-rebond : un node déjà appelé en tant que proxy ou par X-Node-Api-Key ne peut jamais re-proxifier
        if (context.Request.Headers.ContainsKey("X-Forwarded-By") || context.Request.Headers.ContainsKey("X-Node-Api-Key"))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Le chaînage de proxy entre nodes est interdit.\"}");
            return true;
        }

        // Anti-traversée de chemin / injection d'en-tête
        var rawPath = path.Value ?? "";
        var rawQuery = context.Request.QueryString.Value ?? "";
        if (rawPath.Contains("..", StringComparison.Ordinal) ||
            rawPath.Contains('\\') ||
            rawPath.Contains('\r') || rawPath.Contains('\n') ||
            rawPath.Contains("%2e%2e", StringComparison.OrdinalIgnoreCase) ||
            rawQuery.Contains('\r') || rawQuery.Contains('\n'))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Requête invalide bloquée par le filtre de sécurité.\"}");
            return true;
        }

        // Limite de taille du corps relayé (10 Mo max)
        if (context.Request.ContentLength is > 10 * 1024 * 1024)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Corps de requête trop volumineux pour le relais Node.\"}");
            return true;
        }

        var node = nodes.GetRecordById(targetId);
        if (node == null)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(JsonSerializer.Serialize(new
            {
                ok = false,
                message = $"Node cible introuvable ({targetId})."
            }));
            return true;
        }

        var targetUrl = $"{node.Url}{path}{context.Request.QueryString}";
        var client = nodes.GetHttpClient(node.AllowInsecureTls);

        using var forwardReq = new HttpRequestMessage(new HttpMethod(context.Request.Method), targetUrl);
        forwardReq.Headers.Add("X-Node-Api-Key", node.ApiKey);
        forwardReq.Headers.Add("X-Forwarded-By", "Linux-Monitor-Master");
        forwardReq.Headers.Add("X-Master-Host", Environment.MachineName);

        if (context.Request.ContentLength > 0 || context.Request.Headers.ContainsKey("Transfer-Encoding"))
        {
            var streamContent = new StreamContent(context.Request.Body);
            if (!string.IsNullOrWhiteSpace(context.Request.ContentType) &&
                MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var ctHeader))
            {
                streamContent.Headers.ContentType = ctHeader;
            }
            forwardReq.Content = streamContent;
        }

        try
        {
            using var upstreamResp = await client.SendAsync(
                forwardReq,
                HttpCompletionOption.ResponseHeadersRead,
                context.RequestAborted);

            context.Response.StatusCode = (int)upstreamResp.StatusCode;
            if (upstreamResp.Content.Headers.ContentType != null)
            {
                context.Response.ContentType = upstreamResp.Content.Headers.ContentType.ToString();
            }
            context.Response.Headers["X-Proxied-Node"] = node.Id;

            await upstreamResp.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // Client disconnected
        }
        catch (Exception ex)
        {
            if (!context.Response.HasStarted)
            {
                context.Response.StatusCode = StatusCodes.Status502BadGateway;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync(JsonSerializer.Serialize(new
                {
                    ok = false,
                    message = $"Impossible de joindre le node « {node.Name} » ({ex.Message})."
                }));
            }
        }

        return true;
    }
}
