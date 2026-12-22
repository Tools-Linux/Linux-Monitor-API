using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Database;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Network;

namespace Linux_Monitor_API.Services.History;

public class MetricHistoryPoint
{
    public long Ts { get; set; }
    public string Timestamp { get; set; } = "";
    public double Cpu { get; set; }
    public double Mem { get; set; }
    public double Disk { get; set; }
    public double NetRx { get; set; }
    public double NetTx { get; set; }
    public double Load1 { get; set; }
    public double? Temp { get; set; }
}

public class MetricHistoryStats
{
    public int SampleCount { get; set; }
    public double AvgCpu { get; set; }
    public double MaxCpu { get; set; }
    public double AvgMem { get; set; }
    public double MaxMem { get; set; }
    public double MaxDisk { get; set; }
    public double MaxNetRx { get; set; }
    public double MaxNetTx { get; set; }
    public double? MaxTemp { get; set; }
}

public class MetricHistoryResponse
{
    public string Range { get; set; } = "24h";
    public int BucketSeconds { get; set; }
    public List<MetricHistoryPoint> Points { get; set; } = [];
    public MetricHistoryStats Stats { get; set; } = new();
}

/// <summary>
/// Collecte et conserve l'historique CPU/RAM/Disque/Réseau dans SQLite (rétention 31 jours).
/// </summary>
public class MetricsHistoryService : BackgroundService
{
    private const long RetentionSeconds = 31L * 24 * 3600;

    private readonly SqliteDb _db;
    private readonly CpuServices _cpu;
    private readonly MemoryServices _memory;
    private readonly DiskServices _disk;
    private readonly NetworkServices _network;
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;

    public MetricsHistoryService(
        SqliteDb db,
        CpuServices cpu,
        MemoryServices memory,
        DiskServices disk,
        NetworkServices network)
    {
        _db = db;
        _cpu = cpu;
        _memory = memory;
        _disk = disk;
        _network = network;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Petite attente au démarrage pour obtenir un delta CPU/réseau valide
        try { await Task.Delay(TimeSpan.FromSeconds(4), stoppingToken); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RecordSampleAsync();

                if ((DateTimeOffset.UtcNow - _lastPrune) >= TimeSpan.FromHours(1))
                {
                    PruneOldSamples();
                    _lastPrune = DateTimeOffset.UtcNow;
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"MetricsHistoryService error: {ex.Message}");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task RecordSampleAsync()
    {
        var cpu = await _cpu.Get();
        var mem = await _memory.GetAsync();
        var disk = await _disk.Get();
        var nets = await _network.GetNetworkAsync();

        var primaryNet = nets.FirstOrDefault(n => n.Name != "lo" && n.Status == "up") ?? nets.FirstOrDefault();
        var rxMbps = primaryNet?.RxMbps ?? 0;
        var txMbps = primaryNet?.TxMbps ?? 0;
        var load1 = cpu.Load.Length > 0 ? cpu.Load[0] : 0;
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT OR REPLACE INTO metrics_history (ts, cpu, mem, disk, net_rx, net_tx, load1, temp)
VALUES ($ts, $cpu, $mem, $disk, $rx, $tx, $load1, $temp);";
        cmd.Parameters.AddWithValue("$ts", ts);
        cmd.Parameters.AddWithValue("$cpu", Math.Round(cpu.Usage, 2));
        cmd.Parameters.AddWithValue("$mem", Math.Round(mem.Usage, 2));
        cmd.Parameters.AddWithValue("$disk", Math.Round(disk.Usage, 2));
        cmd.Parameters.AddWithValue("$rx", Math.Round(rxMbps, 3));
        cmd.Parameters.AddWithValue("$tx", Math.Round(txMbps, 3));
        cmd.Parameters.AddWithValue("$load1", Math.Round(load1, 2));
        cmd.Parameters.AddWithValue("$temp", cpu.TempCpu.HasValue ? Math.Round(cpu.TempCpu.Value, 1) : DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public MetricHistoryResponse GetHistory(string? range)
    {
        var normalized = (range ?? "24h").Trim().ToLowerInvariant();
        var (windowSec, bucketSec, canonicalRange) = normalized switch
        {
            "1h" => (3600L, 60, "1h"),
            "24h" => (86400L, 360, "24h"),
            "7d" or "7j" => (7L * 86400L, 2520, "7d"),
            "30d" or "30j" => (30L * 86400L, 10800, "30d"),
            _ => (86400L, 360, "24h")
        };

        var sinceTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - windowSec;
        var points = new List<MetricHistoryPoint>();

        using var conn = _db.OpenConnection();

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = @"
SELECT
    (ts / $bucket) * $bucket AS bts,
    AVG(cpu),
    AVG(mem),
    AVG(disk),
    AVG(net_rx),
    AVG(net_tx),
    AVG(load1),
    AVG(temp)
FROM metrics_history
WHERE ts >= $since
GROUP BY bts
ORDER BY bts ASC;";
            cmd.Parameters.AddWithValue("$bucket", bucketSec);
            cmd.Parameters.AddWithValue("$since", sinceTs);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var bts = reader.GetInt64(0);
                points.Add(new MetricHistoryPoint
                {
                    Ts = bts,
                    Timestamp = DateTimeOffset.FromUnixTimeSeconds(bts).ToString("O"),
                    Cpu = Math.Round(reader.GetDouble(1), 2),
                    Mem = Math.Round(reader.GetDouble(2), 2),
                    Disk = Math.Round(reader.GetDouble(3), 2),
                    NetRx = Math.Round(reader.GetDouble(4), 3),
                    NetTx = Math.Round(reader.GetDouble(5), 3),
                    Load1 = Math.Round(reader.GetDouble(6), 2),
                    Temp = reader.IsDBNull(7) ? null : Math.Round(reader.GetDouble(7), 1)
                });
            }
        }

        var stats = QueryStatsSince(conn, sinceTs);

        return new MetricHistoryResponse
        {
            Range = canonicalRange,
            BucketSeconds = bucketSec,
            Points = points,
            Stats = stats
        };
    }

    public MetricHistoryStats GetLast24hStats()
    {
        var sinceTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 86400L;
        using var conn = _db.OpenConnection();
        return QueryStatsSince(conn, sinceTs);
    }

    private static MetricHistoryStats QueryStatsSince(Microsoft.Data.Sqlite.SqliteConnection conn, long sinceTs)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT
    COUNT(*),
    COALESCE(AVG(cpu), 0),
    COALESCE(MAX(cpu), 0),
    COALESCE(AVG(mem), 0),
    COALESCE(MAX(mem), 0),
    COALESCE(MAX(disk), 0),
    COALESCE(MAX(net_rx), 0),
    COALESCE(MAX(net_tx), 0),
    MAX(temp)
FROM metrics_history
WHERE ts >= $since;";
        cmd.Parameters.AddWithValue("$since", sinceTs);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return new MetricHistoryStats();

        return new MetricHistoryStats
        {
            SampleCount = reader.GetInt32(0),
            AvgCpu = Math.Round(reader.GetDouble(1), 1),
            MaxCpu = Math.Round(reader.GetDouble(2), 1),
            AvgMem = Math.Round(reader.GetDouble(3), 1),
            MaxMem = Math.Round(reader.GetDouble(4), 1),
            MaxDisk = Math.Round(reader.GetDouble(5), 1),
            MaxNetRx = Math.Round(reader.GetDouble(6), 2),
            MaxNetTx = Math.Round(reader.GetDouble(7), 2),
            MaxTemp = reader.IsDBNull(8) ? null : Math.Round(reader.GetDouble(8), 1)
        };
    }

    private void PruneOldSamples()
    {
        var cutoff = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - RetentionSeconds;
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM metrics_history WHERE ts < $cutoff;";
        cmd.Parameters.AddWithValue("$cutoff", cutoff);
        cmd.ExecuteNonQuery();
    }
}
