using System.Collections.Concurrent;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Audit;

namespace Linux_Monitor_API.Services.Nodes;

/// <summary>
/// Vérifie discrètement tous les nodes distants configurés toutes les 60 secondes.
/// Déclenche une alerte Discord « Node hors ligne » après 2 échecs consécutifs (anti-faux positifs)
/// et une alerte « Node de retour en ligne » avec la durée d'indisponibilité dès qu'il répond de nouveau.
/// </summary>
public class NodeHealthMonitorService : BackgroundService
{
    private sealed class NodeMonitorState
    {
        public int ConsecutiveFailures { get; set; }
        public bool AlertedOffline { get; set; }
        public DateTimeOffset? OfflineSince { get; set; }
    }

    private readonly NodesService _nodes;
    private readonly DiscordAlertService _discord;
    private readonly AuditService _audit;
    private readonly ConcurrentDictionary<string, NodeMonitorState> _states = new(StringComparer.OrdinalIgnoreCase);

    public NodeHealthMonitorService(
        NodesService nodes,
        DiscordAlertService discord,
        AuditService audit)
    {
        _nodes = nodes;
        _discord = discord;
        _audit = audit;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Attendre 25s après le démarrage pour éviter les faux positifs au boot
        try { await Task.Delay(TimeSpan.FromSeconds(25), stoppingToken); }
        catch (OperationCanceledException) { return; }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await CheckAllNodesAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Non bloquant
            }

            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken))
                    break;
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task CheckAllNodesAsync(CancellationToken ct)
    {
        var records = _nodes.GetAllRecords();
        var activeIds = new HashSet<string>(records.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);

        // Purger les états des nodes supprimés
        foreach (var staleId in _states.Keys.Where(id => !activeIds.Contains(id)).ToList())
        {
            _states.TryRemove(staleId, out _);
        }

        if (records.Count == 0) return;

        var probes = records.Select(async node =>
        {
            var summary = await _nodes.ProbeNodeAsync(node, ct);
            var state = _states.GetOrAdd(node.Id, _ => new NodeMonitorState());

            if (summary.Status == "online")
            {
                if (state.AlertedOffline)
                {
                    var downtime = state.OfflineSince.HasValue
                        ? DateTimeOffset.UtcNow - state.OfflineSince.Value
                        : (TimeSpan?)null;

                    state.AlertedOffline = false;
                    state.OfflineSince = null;
                    state.ConsecutiveFailures = 0;

                    _audit.Log(
                        "nodes",
                        "info",
                        "Node de retour en ligne",
                        "node-monitor",
                        "-",
                        $"Le node {node.Name} ({node.Url}) est de nouveau en ligne ({summary.LatencyMs} ms).",
                        true);

                    await _discord.SendNodeStatusEmbedAsync(
                        node.Name,
                        node.Group,
                        node.Url,
                        isOnline: true,
                        detail: null,
                        latencyMs: summary.LatencyMs,
                        downtime: downtime,
                        ct: ct);
                }
                else
                {
                    state.ConsecutiveFailures = 0;
                }
            }
            else
            {
                state.ConsecutiveFailures++;
                if (state.ConsecutiveFailures == 1)
                {
                    state.OfflineSince ??= DateTimeOffset.UtcNow;
                }

                // 2 échecs consécutifs (2 minutes) avant d'envoyer l'alerte Discord
                if (state.ConsecutiveFailures >= 2 && !state.AlertedOffline)
                {
                    state.AlertedOffline = true;
                    state.OfflineSince ??= DateTimeOffset.UtcNow;

                    _audit.Log(
                        "nodes",
                        "critical",
                        "Node hors ligne",
                        "node-monitor",
                        "-",
                        $"Le node {node.Name} ({node.Url}) ne répond plus : {summary.Error ?? summary.Status}.",
                        false);

                    await _discord.SendNodeStatusEmbedAsync(
                        node.Name,
                        node.Group,
                        node.Url,
                        isOnline: false,
                        detail: summary.Error ?? summary.Status,
                        ct: ct);
                }
            }
        });

        await Task.WhenAll(probes);
    }
}
